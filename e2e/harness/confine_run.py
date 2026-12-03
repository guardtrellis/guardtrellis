"""Run one command confined, and report every write it made outside its sandbox.

Started by ``harness/confine.py`` as root, as PID 1 of fresh mount, PID and IPC namespaces
(``unshare --mount --pid --ipc --fork --kill-child``), with the interpreter in isolated
mode (``-I -S``): standard library only, nothing imported from the suite.

    confine_run.py SPEC_JSON -- ARGV...

SPEC_JSON: ``{"capture": dir, "sandbox": dir, "home": dir, "uid": n, "timeout": s,
"cwd": dir, "setpriv": path}``.

1. A tmpfs at ``capture/ns`` holds the new root's layers. Every real filesystem mount is
   an overlay in the new root: the real files below, a fresh empty upper layer above, so
   whatever the command writes there lands in the upper layer and never on disk. A mount
   that is read-only is bound read-only; a network or FUSE mount is left out.
2. ``/dev`` is a fresh tmpfs, writable by anyone (so a write there is captured, not
   refused), holding only bind mounts of null, zero, full, random, urandom and tty, the
   ``fd`` links and an empty ``shm``. ``/proc`` is this PID namespace's own; ``/sys`` is
   read-only.
3. The sandbox is bound read-write at its own path and owned by the confined uid; the
   account database names the sandbox's HOME as that uid's home.
4. The command runs chrooted there as the unprivileged uid, keeping only
   CAP_DAC_READ_SEARCH (it may read and traverse anything, as the suite's own user could,
   and write only where an ordinary user can), with no_new_privs.
5. When it exits, or at the timeout, every process left in the namespace is killed, then
   each upper layer and the fresh ``/dev`` are listed: every file, link, special file or
   new directory there is a write outside the sandbox. Files are copied out whole to
   ``capture/files`` for the leak search, and ``capture/manifest.json`` lists them all.

Detection rests on the upper layers only, never on the command's output or exit status.
Nothing is written to stdout or stderr (they are the command's); a setup failure is
reported in the manifest and the command is not run at all.
"""

from __future__ import annotations

import ctypes
import json
import os
import select
import shutil
import signal
import stat
import sys
import time

MS_RDONLY = 0x1
MS_NOSUID = 0x2
MS_NODEV = 0x4
MS_NOEXEC = 0x8
MS_REMOUNT = 0x20
MS_BIND = 0x1000
MS_REC = 0x4000
MS_PRIVATE = 0x40000

PSEUDO = {
    "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "mqueue", "bpf", "tracefs",
    "debugfs", "securityfs", "pstore", "configfs", "fusectl", "hugetlbfs", "autofs",
    "binfmt_misc", "rpc_pipefs", "nsfs", "efivarfs", "selinuxfs",
}  # fmt: skip
REMOTE = ("fuse", "nfs", "cifs", "smb", "9p", "ceph", "glusterfs", "afs", "davfs", "sshfs", "virtiofs")
OWN = ("/proc", "/sys", "/dev")  # built fresh below
DEVICES = ("null", "zero", "full", "random", "urandom", "tty")
LINKS = {"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"}

_libc = ctypes.CDLL(None, use_errno=True)
_libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]


def _b(value: str | None) -> bytes | None:
    return None if value is None else os.fsencode(value)


def mount(source: str | None, target: str, fstype: str | None, flags: int, data: str | None = None) -> None:
    if _libc.mount(_b(source), _b(target), _b(fstype), flags, _b(data)) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"mount {fstype or 'bind'} {source} on {target}: {os.strerror(errno)}")


def _unescape(field: str) -> str:
    out, i = [], 0
    while i < len(field):
        if field[i] == "\\" and i + 3 < len(field) and field[i + 1 : i + 4].isdigit():
            out.append(chr(int(field[i + 1 : i + 4], 8)))
            i += 4
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def mounts() -> list[tuple[str, str, bool]]:
    """``(mount point, fs type, read-only)``, the top mount per point, parents first."""
    found: dict[str, tuple[str, str, bool]] = {}
    with open("/proc/self/mountinfo", encoding="utf-8") as handle:
        for line in handle:
            left, _, right = line.partition(" - ")
            fields = left.split()
            point = _unescape(fields[4])
            fstype = right.split()[0]
            found[point] = (point, fstype, "ro" in fields[5].split(","))
    return sorted(found.values(), key=lambda m: (m[0].count("/") if m[0] != "/" else 0, m[0]))


def _under(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _escape_option(path: str) -> str:
    return path.replace("\\", "\\\\").replace(",", "\\,").replace(":", "\\:")


def build(spec: dict, layers: str, notes: list[str]) -> tuple[str, list[tuple[str, str]], set[str]]:
    """The new root; ``(mount point, upper dir)`` per overlay; names created in /dev."""
    root = os.path.join(layers, "root")
    os.mkdir(root)
    overlays: list[tuple[str, str]] = []
    capture = spec["capture"]
    for index, (point, fstype, readonly) in enumerate(mounts()):
        if any(_under(point, own) for own in OWN) or _under(point, capture) or _under(point, spec["sandbox"]):
            continue
        if fstype in PSEUDO:
            continue
        target = root + point if point != "/" else root
        if any(fstype.startswith(r) for r in REMOTE):
            notes.append(f"not visible: {point} ({fstype})")
            continue
        if point != "/" and not os.path.isdir(point):
            # A file bind-mounted on its own (a container's /etc/resolv.conf): read-only.
            if os.path.lexists(target) and not os.path.isdir(target):
                mount(point, target, None, MS_BIND)
                mount(None, target, None, MS_REMOUNT | MS_BIND | MS_RDONLY)
            else:
                notes.append(f"not visible: {point} ({fstype}; no mount point for it in the new root)")
            continue
        if point != "/" and not os.path.isdir(target):
            notes.append(f"not visible: {point} ({fstype}; no mount point for it in the new root)")
            continue
        if readonly and point != "/":
            mount(point, target, None, MS_BIND)
            mount(None, target, None, MS_REMOUNT | MS_BIND | MS_RDONLY)
            continue
        upper = os.path.join(layers, f"u{index}")
        work = os.path.join(layers, f"w{index}")
        os.mkdir(upper)
        os.mkdir(work)
        options = f"lowerdir={_escape_option(point)},upperdir={upper},workdir={work}"
        try:
            mount("overlay", target, "overlay", 0, options)
        except OSError as error:
            if point == "/":
                raise
            mount(point, target, None, MS_BIND)
            mount(None, target, None, MS_REMOUNT | MS_BIND | MS_RDONLY)
            notes.append(f"read-only, not captured: {point} ({fstype}; overlay refused: {error.strerror})")
            continue
        overlays.append((point, upper))
    # /dev: a fresh tmpfs anyone may write, so a write there is captured.
    dev = os.path.join(root, "dev")
    mount("tmpfs", dev, "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=1777")
    ours = set()
    for name in DEVICES:
        real = os.path.join("/dev", name)
        if os.path.exists(real):
            target = os.path.join(dev, name)
            with open(target, "wb"):
                pass
            os.chmod(target, 0o666)
            mount(real, target, None, MS_BIND)
            ours.add(name)
    for name, target in LINKS.items():
        os.symlink(target, os.path.join(dev, name))
        ours.add(name)
    os.mkdir(os.path.join(dev, "shm"))
    os.chmod(os.path.join(dev, "shm"), 0o1777)
    ours.add("shm")
    mount("proc", os.path.join(root, "proc"), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    sys_target = os.path.join(root, "sys")
    if os.path.isdir("/sys") and os.path.isdir(sys_target):
        mount("/sys", sys_target, None, MS_BIND)
        mount(None, sys_target, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)
    # The sandbox, writable, owned by the confined uid.
    uid = int(spec["uid"])
    _own(spec["sandbox"], uid)
    mount(spec["sandbox"], root + spec["sandbox"], None, MS_BIND | MS_REC)
    # The account database: the confined uid's home is the sandbox's HOME.
    for name, line in (
        ("passwd", f"gt-e2e:x:{uid}:{uid}:GuardTrellis e2e:{spec['home']}:/bin/sh\n"),
        ("group", f"gt-e2e:x:{uid}:\n"),
    ):
        real = os.path.join("/etc", name)
        target = os.path.join(root, "etc", name)
        if not os.path.isfile(target):
            continue
        with open(real, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        made = os.path.join(layers, name)
        with open(made, "w", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") or not text else text + "\n")
            handle.write(line)
        os.chmod(made, 0o644)
        mount(made, target, None, MS_BIND)
        mount(None, target, None, MS_REMOUNT | MS_BIND | MS_RDONLY)
    return root, overlays, ours


def _own(top: str, uid: int) -> None:
    """The sandbox's files become the confined uid's (never through a link; a file with
    other hard links keeps its owner, since it may be shared with a path outside)."""
    os.lchown(top, uid, uid)
    for directory, dirnames, filenames in os.walk(top, followlinks=False):
        for name in dirnames + filenames:
            path = os.path.join(directory, name)
            info = os.lstat(path)
            if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                continue
            os.lchown(path, uid, uid)


def run(spec: dict, root: str, argv: list[str]) -> tuple[int | None, bool, float]:
    """``(returncode or -signal, timed out, milliseconds)``; every other process in the
    namespace is killed before this returns."""
    uid = str(spec["uid"])
    caps = "-all,+dac_read_search"
    command = [
        spec["setpriv"], "--reuid", uid, "--regid", uid, "--clear-groups",
        f"--inh-caps={caps}", f"--ambient-caps={caps}", f"--bounding-set={caps}", "--no-new-privs", "--", *argv,
    ]  # fmt: skip
    start = time.perf_counter()
    child = os.fork()
    if child == 0:
        try:
            for number in (signal.SIGINT, signal.SIGTERM, signal.SIGPIPE):
                signal.signal(number, signal.SIG_DFL)
            os.chroot(root)
            os.chdir(spec["cwd"])
            os.execv(spec["setpriv"], command)
        except BaseException:  # noqa: BLE001 - the child must never return into the wrapper
            os._exit(125)
    timed_out = False
    status = None
    pidfd = os.pidfd_open(child)
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    remaining = float(spec["timeout"])
    deadline = start + remaining
    while True:
        if poller.poll(max(0, int(remaining * 1000))):
            _, status = os.waitpid(child, 0)
            break
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            timed_out = True
            break
    elapsed = (time.perf_counter() - start) * 1000
    os.close(pidfd)
    try:
        os.kill(-1, signal.SIGKILL)  # as PID 1: everyone else in this namespace
    except ProcessLookupError:
        pass
    while True:
        try:
            pid, value = os.waitpid(-1, 0)
        except ChildProcessError:
            break
        if pid == child:
            status = value
    if timed_out or status is None:
        return None, True, elapsed
    code = os.waitstatus_to_exitcode(status)
    return code, False, elapsed


def scan(capture: str, root: str, overlays: list[tuple[str, str]], ours: set[str]) -> tuple[list[dict], list[str]]:
    writes: list[dict] = []
    errors: list[str] = []
    files = os.path.join(capture, "files")

    def export(path: str) -> str | None:
        os.makedirs(files, exist_ok=True)
        copy = os.path.join(files, str(len(writes)))
        try:
            shutil.copyfile(path, copy, follow_symlinks=False)
        except OSError as error:
            errors.append(f"could not copy {path}: {error.strerror}")
            return None
        return copy

    def visit(upper: str, shown: str, real: str | None) -> None:
        """``upper``: an entry in a capture layer; ``shown``: its path in the system;
        ``real``: where it would be on disk (None for the fresh /dev)."""
        try:
            info = os.lstat(upper)
        except OSError as error:
            errors.append(f"could not read {shown}: {error.strerror}")
            return
        existed = real is not None and os.path.lexists(real)
        if stat.S_ISCHR(info.st_mode) and info.st_rdev == 0:
            writes.append({"path": shown, "kind": "deleted"})
        elif stat.S_ISDIR(info.st_mode):
            if not existed:
                writes.append({"path": shown, "kind": "new directory"})
            elif _opaque(upper):
                writes.append({"path": shown, "kind": "replaced directory"})
            try:
                names = sorted(os.listdir(upper))
            except OSError as error:
                errors.append(f"could not list {shown}: {error.strerror}")
                return
            for name in names:
                visit(os.path.join(upper, name), os.path.join(shown, name), os.path.join(real, name) if real else None)
        elif stat.S_ISREG(info.st_mode):
            kind = "changed file" if existed else "new file"
            writes.append({"path": shown, "kind": kind, "size": info.st_size, "copy": export(upper)})
        elif stat.S_ISLNK(info.st_mode):
            writes.append({"path": shown, "kind": "link", "target": os.readlink(upper)})
        else:
            writes.append({"path": shown, "kind": "special file"})

    for point, upper in overlays:
        for name in sorted(os.listdir(upper)):
            shown = os.path.join(point, name)
            visit(os.path.join(upper, name), shown, shown)
    dev = os.path.join(root, "dev")
    for name in sorted(os.listdir(dev)):
        if name == "shm":
            for inner in sorted(os.listdir(os.path.join(dev, "shm"))):
                visit(os.path.join(dev, "shm", inner), f"/dev/shm/{inner}", None)
        elif name not in ours:
            visit(os.path.join(dev, name), f"/dev/{name}", None)
    return writes, errors


def _opaque(path: str) -> bool:
    try:
        return os.getxattr(path, "trusted.overlay.opaque", follow_symlinks=False) == b"y"
    except OSError:
        return False


def main() -> int:
    split = sys.argv.index("--")
    spec = json.loads(sys.argv[1])
    argv = sys.argv[split + 1 :]
    capture = spec["capture"]
    manifest: dict = {"confined": False, "writes": [], "notes": [], "errors": []}

    def report(code: int) -> int:
        path = os.path.join(capture, "manifest.json")
        with open(path + ".tmp", "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
        os.replace(path + ".tmp", path)
        return code

    marks = {"start": time.perf_counter()}
    manifest["timings_ms"] = timings = {}
    layers = os.path.join(capture, "ns")
    if os.getpid() != 1:
        # kill(-1) below must reach this namespace only: never run outside a fresh one.
        manifest["error"] = "not PID 1 of a fresh PID namespace"
        return report(125)
    try:
        mount(None, "/", None, MS_REC | MS_PRIVATE)
        mount("tmpfs", layers, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0700")
        root, overlays, ours = build(spec, layers, manifest["notes"])
    except Exception as error:  # noqa: BLE001 - reported, and the command never runs
        manifest["error"] = f"{type(error).__name__}: {error}"
        return report(125)
    manifest["confined"] = True
    timings["setup"] = (time.perf_counter() - marks["start"]) * 1000
    code, timed_out, elapsed = run(spec, root, argv)
    marks["ran"] = time.perf_counter()
    manifest.update(returncode=code, timed_out=timed_out, duration_ms=elapsed)
    try:
        manifest["writes"], manifest["errors"] = scan(capture, root, overlays, ours)
    except Exception as error:  # noqa: BLE001
        manifest["errors"].append(f"scan failed: {type(error).__name__}: {error}")
    timings["scan"] = (time.perf_counter() - marks["ran"]) * 1000
    timings["run"] = elapsed
    return report(0 if code is None else (code if code >= 0 else 128 - code))


if __name__ == "__main__":
    sys.exit(main())
