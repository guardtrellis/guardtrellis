"""Confined runs: every hook, install, delivery and performance run of the binary under
test, and every real-host CLI run, on Linux as root (CI runs the suite under sudo), goes
through ``confine_run.py``, which captures every write outside the scenario's root in
overlay upper layers (see its docstring). Hook, install, delivery and performance runs
also get their own network namespace with only loopback; real-host CLIs keep the host's
network (they need the recorder), so their network-leak check is "not covered".

``wrap`` turns a command into its confined form; ``collect`` reads what the run wrote
outside. Each capture is also kept in ``RECORDED`` until the test that made it ends:
the judge consumes the captures of the runs it judges, and conftest fails any test that
leaves a capture with writes in it unconsumed, so no run of the binary goes unchecked.
``taint`` marks a sandbox a run has touched: from then on ``safefs`` edits it confined.

``GT_E2E_REQUIRE_CONFINE=1`` (CI) makes the session fail when confinement is not
available; ``GT_E2E_NO_CONFINE=1`` turns it off (for managed-scope runs on a disposable
machine, which write root-owned system paths on purpose).
"""

from __future__ import annotations

import atexit
import marshal
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

WRAPPER = Path(__file__).with_name("confine_run.py")
FIRST_UID = 61234
CAPTURE_MIB = 256  # the capture layers' tmpfs; filling it fails the run


@dataclass
class OutsideWrite:
    path: str
    kind: str  # "new file", "changed file", "deleted", "new directory", "link", ...
    copy: Path | None = None  # the file's bytes, copied out of the capture layer
    target: str | None = None  # a link's target
    xattrs: dict[str, str] = field(default_factory=dict)

    def describe(self) -> str:
        return f"{self.kind} {self.path}"

    def names(self) -> list[str]:
        """Text the write carries besides its bytes: its path, a link's target, xattrs."""
        return [self.path, *([self.target] if self.target else []), *self.xattrs, *self.xattrs.values()]


@dataclass
class Capture:
    """What one confined run wrote outside its sandbox."""

    directory: Path
    writes: list[OutsideWrite] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str | None = None  # confinement could not be set up; the command did not run
    complete: bool = True  # False when the capture layers could not be read in full
    full: list[str] = field(default_factory=list)  # capture tmpfs that filled up
    network: bool = False  # True: the run kept the host's network (real-host CLIs)
    consumed: bool = False
    manifest: dict = field(default_factory=dict, repr=False)

    def problems(self) -> list[str]:
        found = [f"wrote outside the sandbox: {w.describe()}" for w in self.writes]
        if self.error:
            found.append(f"could not confine the run: {self.error}")
        found += [f"the capture filled up ({name}): writes outside the sandbox were cut short" for name in self.full]
        return found


RECORDED: list[Capture] = []
_LOCK = threading.Lock()
_STATE: dict[str, object] = {}
_TAINTED: set[str] = set()


def taint(root: Path) -> None:
    """A run of something the suite does not trust happened in ``root``: from now on the
    harness edits it only confined (``safefs``)."""
    _TAINTED.add(os.path.abspath(root))


def tainted(root: Path) -> bool:
    return os.path.abspath(root) in _TAINTED


def disabled() -> bool:
    return os.environ.get("GT_E2E_NO_CONFINE") == "1"


def required() -> bool:
    return os.environ.get("GT_E2E_REQUIRE_CONFINE") == "1"


def tools() -> str | None:
    return shutil.which("unshare")


def capture_root() -> Path:
    root = _STATE.get("root")
    if root is None:
        root = Path(tempfile.mkdtemp(prefix="gt-e2e-captures-"))
        atexit.register(shutil.rmtree, root, True)
        _STATE["root"] = root
    return root  # type: ignore[return-value]


def configure(root: Path) -> None:
    """Keep captures under the suite's own temp tree (conftest: the pytest basetemp)."""
    root.mkdir(parents=True, exist_ok=True)  # fs-ok: the suite's own capture directory
    _STATE["root"] = root


def confined_uid() -> int:
    uid = _STATE.get("uid")
    if uid is None:
        import grp
        import pwd

        uid = FIRST_UID
        while True:
            try:
                pwd.getpwuid(uid)
            except KeyError:
                try:
                    grp.getgrgid(uid)
                except KeyError:
                    break
            uid += 1
        _STATE["uid"] = uid
    return uid  # type: ignore[return-value]


def unavailable_reason() -> str | None:
    """None when confined runs work here; otherwise why not."""
    if "reason" in _STATE:
        return _STATE["reason"]  # type: ignore[return-value]
    reason = _probe()
    _STATE["reason"] = reason
    return reason


def available() -> bool:
    return unavailable_reason() is None


PROBE = (
    'echo ok > "$0/home/ok"; echo out > /tmp/gt-e2e-confine-probe; '
    'grep ^Cap /proc/self/status > "$0/home/caps"; cat /proc/net/dev > "$0/home/net"; true'
)


def _probe() -> str | None:
    if disabled():
        return "GT_E2E_NO_CONFINE=1"
    if not sys.platform.startswith("linux"):
        return f"{sys.platform}: confinement needs Linux mount namespaces"
    if os.geteuid() != 0:
        return "not root (run the suite under sudo; CI does)"
    if tools() is None:
        return "unshare (util-linux) is needed"
    try:
        with open("/proc/filesystems", encoding="utf-8") as handle:  # fs-ok: a kernel file
            if "overlay" not in handle.read().split():
                return "the kernel has no overlay filesystem"
    except OSError as error:
        return f"cannot read /proc/filesystems: {error}"
    sandbox = Path(tempfile.mkdtemp(prefix="gt-e2e-confine-probe-"))
    home = sandbox / "home"
    try:
        home.mkdir()  # fs-ok: the probe's own new directory
        argv, capture = wrap(["/bin/sh", "-c", PROBE, str(sandbox)], sandbox, {"HOME": str(home)}, sandbox, 60)
        proc = subprocess.run(
            argv,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            timeout=120,
            check=False,
            env={"PATH": "/usr/bin:/bin"},
        )
        found = collect(capture, record=False)
        if found.error:
            return f"confinement failed: {found.error}"
        if proc.returncode != 0 or not (home / "ok").exists():
            return f"a confined probe did not run (exit {proc.returncode}): {proc.stderr[-300:]!r}"
        if [w.path for w in found.writes] != ["/tmp/gt-e2e-confine-probe"]:
            return f"a confined probe's write outside was not captured: {[w.describe() for w in found.writes]}"
        if os.path.lexists("/tmp/gt-e2e-confine-probe"):
            return "a confined probe wrote to the real /tmp"
        from . import safefs

        caps = safefs.read_text(sandbox, home / "caps")
        if any(line.split()[1].strip("0") for line in caps.splitlines()):
            return f"a confined probe kept capabilities: {caps!r}"
        net = safefs.read_text(sandbox, home / "net").splitlines()[2:]
        devices = [line.split(":")[0].strip() for line in net]
        if devices != ["lo"]:
            return f"a confined probe saw network devices besides lo: {devices}"
        shutil.rmtree(capture, ignore_errors=True)  # fs-ok: the probe's capture directory
        return None
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        return f"a confined probe failed: {error}"
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)  # fs-ok: the probe's own sandbox


def wrap(
    argv: list[str],
    sandbox: Path,
    env: dict[str, str] | object,
    cwd: Path,
    timeout: float,
    *,
    network: bool = False,
) -> tuple[list[str], Path]:
    """The confined command line for ``argv`` and the capture directory it reports into.
    ``network``: keep the host's network (real-host CLIs, which need the recorder);
    otherwise the run gets its own network namespace with only loopback."""
    unshare = tools()
    assert unshare is not None
    with _LOCK:
        _STATE["seq"] = int(_STATE.get("seq", 0)) + 1  # type: ignore[call-overload]
        capture = capture_root() / f"{_STATE['seq']}-{os.getpid()}"
    (capture / "ns").mkdir(parents=True)  # fs-ok: a capture directory the suite makes
    home = str(env.get("HOME", sandbox)) if isinstance(env, dict) else str(sandbox)  # type: ignore[union-attr]
    spec = {
        "capture": str(capture),
        "sandbox": str(Path(sandbox).resolve()),
        "home": home,
        "uid": confined_uid(),
        "timeout": float(timeout),
        "cwd": str(cwd),
        "network": network,
        "traverse": traverse(),
        "capture_mib": int(_STATE.get("capture_mib", CAPTURE_MIB)),  # type: ignore[call-overload]
    }
    namespaces = ["--mount", "--pid", "--ipc"] + ([] if network else ["--net"])
    command = [
        unshare, *namespaces, "--fork", "--kill-child", "--propagation", "private", "--",
        sys.executable, "-I", "-S", str(WRAPPER), marshal.dumps(spec).hex(), "--", *argv,
    ]  # fmt: skip
    return command, capture


# --- What the confined uid must be able to reach -------------------------------------------
# With no capabilities, the uid traverses only directories searchable by others. The
# wrapper makes the directories above what a run needs searchable, in the overlay only.
# What a run needs comes from trusted paths only, never from a command line or a file the
# binary wrote (e2e review 5, N1): the binary under test as the suite resolved it, the
# suite's own interpreter and checkout, and the paths a test registers for its own fakes
# (``trust``). For a Python program, its interpreter, venv and import path are worked out
# by reading pyvenv.cfg and .pth files (no-follow, regular files, capped), never by running
# anything as root.

_TRUSTED: set[str] = set()
_TRAVERSE: list[str] | None = None
READ_CAP = 256 * 1024


def trust(*paths: str | Path) -> None:
    """Paths whose directories confined runs may traverse: the binary under test, a test's
    own fake or launcher. Never a path the binary under test wrote."""
    global _TRAVERSE
    for path in paths:
        if path:
            _TRUSTED.add(os.path.abspath(str(path)))
    _TRAVERSE = None


def _read_small(path: str) -> str:
    """A small regular file, never through a link, never blocking; '' otherwise."""
    import stat

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)  # fs-ok: a trusted program's own files
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        return os.read(fd, READ_CAP).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _python_dirs(interpreter: str) -> set[str]:
    """Where a Python interpreter reads from: its own directory, its venv, the base install
    pyvenv.cfg names, site-packages and the paths its .pth files add (editable installs)."""
    found = {os.path.dirname(interpreter), os.path.dirname(os.path.realpath(interpreter))}
    venv = os.path.dirname(os.path.dirname(os.path.abspath(interpreter)))
    config = _read_small(os.path.join(venv, "pyvenv.cfg"))
    prefixes = [venv, os.path.dirname(os.path.dirname(os.path.realpath(interpreter)))]
    for line in config.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "home" and value.strip():
            prefixes.append(os.path.dirname(value.strip()))
    for prefix in prefixes:
        found.add(prefix)
        lib = os.path.join(prefix, "lib")
        try:
            versions = [n for n in os.listdir(lib) if n.startswith("python")]
        except OSError:
            versions = []
        for version in versions:
            site = os.path.join(lib, version, "site-packages")
            found.update({os.path.join(lib, version), site})
            try:
                pth = [n for n in os.listdir(site) if n.endswith(".pth")]
            except OSError:
                pth = []
            for name in pth:
                for entry in _read_small(os.path.join(site, name)).splitlines():
                    entry = entry.strip()
                    if entry.startswith("/") and not entry.startswith("import"):
                        found.add(entry)
    return found


def _program_dirs(path: str) -> set[str]:
    """A trusted program's directories, and its interpreter's if it is a script."""
    found: set[str] = set()
    real = os.path.realpath(path)
    for candidate in (path, real):
        found.add(candidate if os.path.isdir(candidate) else os.path.dirname(candidate))
    if os.path.isfile(real):
        head = _read_small(real)[:4096]
        if head.startswith("#!"):
            words = head[2:].splitlines()[0].split() if head[2:].strip() else []
            if words and words[0].startswith("/"):
                found |= _program_dirs(words[0]) if os.path.basename(words[0]) != "env" else set()
                if os.path.basename(words[0]).startswith("python"):
                    found |= _python_dirs(words[0])
        if os.path.basename(real).startswith("python"):
            found |= _python_dirs(real)
    return found


def traverse() -> list[str]:
    """Directories a confined run may reach (above the sandbox, which is always reachable)."""
    global _TRAVERSE
    if _TRAVERSE is None:
        from . import E2E_ROOT

        found: set[str] = {str(E2E_ROOT), sys.prefix, sys.base_prefix}
        found.update(p for p in sys.path if p.startswith("/"))
        found |= _program_dirs(sys.executable)
        for path in sorted(_TRUSTED):
            found |= _program_dirs(path)
        _TRAVERSE = sorted(p for p in found if p.startswith("/"))
    return _TRAVERSE


def collect(capture: Path, *, record: bool = True) -> Capture:
    """Read a confined run's report. A capture with nothing outside is removed at once;
    one with writes keeps its copies until its test ends (``release``)."""
    found = Capture(capture)
    try:
        raw = (capture / "manifest").read_bytes()  # fs-ok: the wrapper's report in a capture directory
        manifest = marshal.loads(raw)
        if not isinstance(manifest, dict):
            raise ValueError("not a manifest")
    except (OSError, ValueError, EOFError, TypeError) as error:
        manifest = {"error": f"the confined run left no report ({type(error).__name__})"}
    found.manifest = manifest
    found.error = manifest.get("error")
    found.notes = list(manifest.get("notes", []))
    found.full = list(manifest.get("full", []))
    found.network = bool(manifest.get("network", False))
    errors = list(manifest.get("errors", []))
    if errors:
        found.complete = False
        found.notes += errors
    for item in manifest.get("writes", []):
        copy = item.get("copy")
        found.writes.append(
            OutsideWrite(
                str(item["path"]),
                str(item["kind"]),
                Path(copy) if copy else None,
                item.get("target"),
                dict(item.get("xattrs", {})),
            )
        )
    if not found.writes:
        shutil.rmtree(capture, ignore_errors=True)  # fs-ok: a capture directory the suite made
    if record:
        with _LOCK:
            RECORDED.append(found)
    return found


def release(captures: list[Capture]) -> None:
    for capture in captures:
        shutil.rmtree(capture.directory, ignore_errors=True)  # fs-ok: capture directories the suite made
