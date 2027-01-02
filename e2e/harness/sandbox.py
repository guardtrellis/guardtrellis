"""Per-test sandboxes and the isolation guard.

Every test gets a fresh temporary root holding a HOME, the ``XDG_*`` directories, a TMPDIR
and a project directory that is a git repository. Commands run with an environment built
from scratch around those (``Sandbox.env``), never with the real HOME.

``IsolationGuard`` watches the places GuardTrellis or a host would write outside a sandbox
(host hook configs in the real home, GuardTrellis's config, state and log directories,
system-wide managed locations) and the repository checkout. It snapshots them before a
test and compares after; any difference fails the test, naming each path, and the
original bytes of changed files are saved inside the test's sandbox for a person to put
back. The guard never writes to a watched path itself, and reads without following links.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import REPO_ROOT, safefs
from .leaks import expanded_texts

# Relative to a home directory. Directories are watched recursively, files singly.
HOME_WATCH = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".cursor/hooks.json",
    ".copilot/hooks",
    ".copilot/config.json",
    ".config/guardtrellis",
    ".local/state/guardtrellis",
    ".local/share/guardtrellis",
    ".cache/guardtrellis",
    ".guardtrellis.toml",
    "Library/Logs/GuardTrellis",
    "Library/Application Support/GuardTrellis",
    "AppData/Local/GuardTrellis",
    "AppData/Roaming/GuardTrellis",
)
SYSTEM_WATCH = (
    "/etc/guardtrellis",
    "/etc/claude-code",
    "/etc/codex",
    "/etc/cursor",
    "/Library/Application Support/GuardTrellis",
    "/Library/Application Support/ClaudeCode",
    "/Library/Application Support/Cursor",
    "C:/ProgramData/GuardTrellis",
    "C:/Program Files/ClaudeCode",
)
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_WALK_FILES = 5000
SANDBOX_WALK_FILES = 50_000


def real_homes() -> list[Path]:
    """The home from the environment, the real one run.py replaced it with a fresh one, and
    the account database's (they can differ, and GuardTrellis's config loader uses the
    latter on purpose)."""
    homes = [Path(os.path.expanduser("~"))]
    if os.environ.get("GT_E2E_REAL_HOME"):  # run.py gave the run a fresh HOME; this is the real one
        homes.append(Path(os.environ["GT_E2E_REAL_HOME"]))
    try:
        import pwd

        homes.append(Path(pwd.getpwuid(os.getuid()).pw_dir))
    except (ImportError, KeyError):
        pass
    return list(dict.fromkeys(h.resolve() for h in homes if str(h) not in ("", "/")))


@dataclass(frozen=True)
class Entry:
    kind: str  # "file", "dir", "link", "other"
    size: int
    mtime_ns: int
    digest: str | None  # a file's sha256, or a link's target
    data: bytes | None  # small files only, for restore
    xattrs: tuple[tuple[str, bytes], ...] = ()  # sandbox walks only


_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _xattrs(path: Path) -> tuple[tuple[str, bytes], ...]:
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except (OSError, AttributeError):
        return ()
    found = []
    for name in sorted(names):
        try:
            found.append((name, os.getxattr(path, name, follow_symlinks=False)))
        except OSError:
            continue
    return tuple(found)


def _entry(path: Path, *, with_xattrs: bool = False) -> Entry | None:
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        return Entry("other", 0, 0, None, None)
    attrs = _xattrs(path) if with_xattrs else ()
    if stat.S_ISLNK(info.st_mode):
        return Entry("link", 0, info.st_mtime_ns, os.readlink(path), None, attrs)
    if stat.S_ISDIR(info.st_mode):
        return Entry("dir", 0, 0, None, None, attrs)
    if not stat.S_ISREG(info.st_mode):
        return Entry("other", info.st_size, info.st_mtime_ns, None, None, attrs)
    data = None
    digest = None
    if info.st_size <= MAX_SNAPSHOT_BYTES:
        try:
            # Never through a link swapped in since lstat, never blocking on a FIFO, and
            # only a regular file (the walk reaches it through real directories only).
            fd = os.open(
                path, _READ_FLAGS
            )  # fs-ok: a walk through real directories only; no-follow, non-blocking, fstat-checked
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    data = os.read(fd, MAX_SNAPSHOT_BYTES + 1)[:MAX_SNAPSHOT_BYTES]
                    digest = hashlib.sha256(data).hexdigest()
            finally:
                os.close(fd)
        except OSError:
            pass
    return Entry("file", info.st_size, info.st_mtime_ns, digest, data, attrs)


def _walk(root: Path, *, with_xattrs: bool = False, limit: int | None = None) -> tuple[dict[Path, Entry], bool]:
    """Every entry under ``root`` (links not followed) and whether the walk was complete."""
    limit = MAX_WALK_FILES if limit is None else limit
    found: dict[Path, Entry] = {}
    top = _entry(root, with_xattrs=with_xattrs)
    if top is None:
        return found, True
    found[root] = top
    if top.kind != "dir":
        return found, True
    count = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = Path(directory) / name
            entry = _entry(path, with_xattrs=with_xattrs)
            if entry is not None:
                found[path] = entry
            count += 1
            if count > limit:
                return found, False
    return found, True


def _git_status(root: Path) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain=v1", "--untracked-files=all", "--ignored=no"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "<git status unavailable>"


@dataclass
class Snapshot:
    entries: dict[Path, Entry]
    repo_status: str | None


class IsolationGuard:
    """Fails a test that wrote outside its sandbox (see module docstring)."""

    def __init__(
        self,
        homes: Iterable[Path] | None = None,
        system: Iterable[str] = SYSTEM_WATCH,
        repo: Path | None = REPO_ROOT,
        ignore_repo_paths: Iterable[str] = (),
    ):
        self.homes = list(homes) if homes is not None else real_homes()
        self.watched = [h / rel for h in self.homes for rel in HOME_WATCH]
        self.watched += [Path(p) for p in system]
        self.repo = repo
        self.ignore_repo_paths = tuple(ignore_repo_paths)

    def snapshot(self, with_repo: bool = True) -> Snapshot:
        entries: dict[Path, Entry] = {}
        for path in self.watched:
            entries.update(_walk(path)[0])
        status = self._repo_status() if (with_repo and self.repo) else None
        return Snapshot(entries, status)

    def _repo_status(self) -> str:
        assert self.repo is not None
        lines = _git_status(self.repo).splitlines()
        return "\n".join(line for line in lines if not any(ignored in line for ignored in self.ignore_repo_paths))

    def changes(self, before: Snapshot, after: Snapshot) -> list[str]:
        problems = []
        for path in sorted(set(before.entries) | set(after.entries)):
            old, new = before.entries.get(path), after.entries.get(path)
            if old is None:
                problems.append(f"created {path}")
            elif new is None:
                problems.append(f"removed {path}")
            elif (old.kind, old.digest, old.size) != (new.kind, new.digest, new.size) or (
                old.kind == "file" and old.digest is None and old.mtime_ns != new.mtime_ns
            ):
                problems.append(f"changed {path}")
        if before.repo_status is not None and after.repo_status is not None:
            if before.repo_status != after.repo_status:
                problems.append("the repository checkout changed (git status differs)")
        return problems

    def save_originals(self, before: Snapshot, after: Snapshot, dest: Path) -> list[str]:
        """Copy the snapshot's bytes of every watched file a test changed into ``dest``
        (``tmp_path/isolation-originals``, beside the test's sandbox, where no binary can
        write), so a person can put them back. The guard never writes to the watched paths
        themselves: it did not create them."""
        saved = []
        for path, old in before.entries.items():
            if old.kind != "file" or old.data is None or after.entries.get(path) == old:
                continue
            target = dest / hashlib.sha256(str(path).encode()).hexdigest()[:16]
            target.parent.mkdir(
                parents=True, exist_ok=True
            )  # fs-ok: tmp_path/isolation-originals, beside the sandbox; no binary writes there
            target.write_bytes(old.data)  # fs-ok: a copy into tmp_path/isolation-originals, beside the sandbox
            saved.append(f"original of {path} saved as {target}")
        return saved


# --- Sandboxes ----------------------------------------------------------------------------


@dataclass
class Sandbox:
    root: Path
    unsearched: list[str] = field(default_factory=list, compare=False)  # what could not be searched
    size_mib: int | None = field(default=None, compare=False)  # a size-limited tmpfs, or None

    @property
    def home(self) -> Path:
        return self.root / "home"

    @property
    def project(self) -> Path:
        return self.root / "project"

    @property
    def tmp(self) -> Path:
        return self.root / "tmp"

    def xdg(self, name: str) -> Path:
        return self.root / "xdg" / name

    @property
    def audit_dir(self) -> Path:
        """Expected audit location for the sandbox environment, independent of install state."""
        if sys.platform == "darwin":
            return self.home / "Library" / "Logs" / "GuardTrellis"
        if sys.platform == "win32":
            return self.home / "AppData" / "Local" / "GuardTrellis" / "logs"
        return self.xdg("state") / "guardtrellis"

    def env(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        """An environment built from scratch: PATH and locale from the real one, everything
        that names a home, config, state or temp location pointing into the sandbox."""
        keep = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "SystemRoot", "COMSPEC", "PATHEXT", "WINDIR")
        env = {k: os.environ[k] for k in keep if k in os.environ}
        env.setdefault("LANG", "C.UTF-8")
        home = str(self.home)
        env.update(
            {
                "HOME": home,
                "USERPROFILE": home,
                "APPDATA": str(self.home / "AppData" / "Roaming"),
                "LOCALAPPDATA": str(self.home / "AppData" / "Local"),
                "XDG_CONFIG_HOME": str(self.xdg("config")),
                "XDG_DATA_HOME": str(self.xdg("data")),
                "XDG_STATE_HOME": str(self.xdg("state")),
                "XDG_CACHE_HOME": str(self.xdg("cache")),
                "XDG_RUNTIME_DIR": str(self.xdg("runtime")),
                "TMPDIR": str(self.tmp),
                "TEMP": str(self.tmp),
                "TMP": str(self.tmp),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": str(self.home / ".gitconfig"),
                "GIT_CEILING_DIRECTORIES": str(self.root),  # git never looks above the sandbox
                "PYTHONDONTWRITEBYTECODE": "1",
                "NO_COLOR": "1",
            }
        )
        if extra:
            env.update(extra)
        return env

    def files(self) -> dict[Path, Entry]:
        """Every entry under the sandbox root, ``.git`` included, with links' targets and
        extended attributes (for 'what did the binary write'). Over ``MAX_WALK_FILES``
        entries the walk stops and says so (``unsearched``), never silently."""
        found, complete = _walk(self.root, with_xattrs=True, limit=SANDBOX_WALK_FILES)
        if not complete:
            self.unsearched.append(f"over {SANDBOX_WALK_FILES} entries under the scenario root")
        return found

    def written(self, before: Mapping[Path, Entry]) -> list[Path]:
        """Entries new or changed since ``before``: files, directories, links, others."""
        after = self.files()
        return sorted(p for p, e in after.items() if before.get(p) != e and p != self.root)

    def read_texts(self, paths: Iterable[Path]) -> list[str]:
        """The contents of the regular files among ``paths`` (``safefs`` reads); a file
        that cannot be read safely in full is listed in ``unsearched``."""
        texts = []
        for path in paths:
            try:
                if not stat.S_ISREG(os.lstat(path).st_mode):
                    continue
                texts += expanded_texts(safefs.read_bytes(self.root, path))  # compressed layers too
            except FileNotFoundError:
                continue
            except (OSError, safefs.UnsafePath) as error:
                self.unsearched.append(f"{path}: {error}")
        return texts

    def name_texts(self, paths: Iterable[Path]) -> list[str]:
        """What ``paths`` carry besides contents: each path below the root (every name),
        a link's target, extended attributes' names and values (e2e review 4, S4)."""
        texts = []
        for path in paths:
            try:
                texts.append(path.relative_to(self.root).as_posix())
            except ValueError:
                texts.append(str(path))
            try:
                if os.path.islink(path):
                    texts.append(os.readlink(path))
            except OSError:
                pass
            for name, value in _xattrs(path):
                texts += [name, value.decode("utf-8", errors="replace")]
        return texts

    # The approved helpers for every other file access in the sandbox (``safefs``).
    def write(self, path: Path, content: str | bytes, mode: int = 0o644) -> Path:
        data = content.encode() if isinstance(content, str) else content
        safefs.write_bytes(self.root, path, data, mode)
        return path

    def safe_read_bytes(self, path: Path, **options: Any) -> bytes:
        return safefs.read_bytes(self.root, path, **options)

    def safe_read_text(self, path: Path, **options: Any) -> str:
        return safefs.read_text(self.root, path, **options)

    def remove(self, path: Path) -> None:
        safefs.remove(self.root, path)

    def symlink(self, path: Path, target: str | Path) -> None:
        safefs.symlink(self.root, path, target)

    def safe_mkdir(self, path: Path) -> Path:
        safefs.mkdirs(self.root, path)
        return path

    def filled(self) -> bool:
        """Whether this size-limited sandbox ran out of space (writes in it were cut short)."""
        if str(self.root) not in _MOUNTED:
            return False
        info = os.statvfs(self.root)
        return info.f_bavail * info.f_frsize < FULL_BELOW

    def exists(self, path: Path) -> bool:
        return safefs.exists(self.root, path)

    def is_link(self, path: Path) -> bool:
        return safefs.is_link(self.root, path)

    def plant(self, relative: str, content: str | bytes, *, under: str = "project") -> Path:
        """Write a file the scenario needs, inside the sandbox only."""
        base = self.project if under == "project" else self.home
        return self.write(base / relative, content)


# --- Size-limited sandboxes (e2e review 5, N3) ---------------------------------------------
# Where confined runs are available (Linux as root), each sandbox is a tmpfs of at most
# SANDBOX_MIB, mounted on its own new directory, so a runaway binary cannot fill the real
# disk through it; a sandbox that filled up fails the scenario (``Sandbox.filled``). The
# suite unmounts every sandbox it mounted, and only those.

SANDBOX_MIB = 256
FULL_BELOW = 64 * 1024
_MOUNTED: set[str] = set()
_MS_NOSUID, _MS_NODEV, _MNT_DETACH = 0x2, 0x4, 0x2


def _libc():  # type: ignore[no-untyped-def]
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
    return libc, ctypes


def _mount_tmpfs(root: Path, mib: int) -> None:
    libc, ctypes = _libc()
    options = f"size={mib}m,mode=0700".encode()
    if libc.mount(b"gt-e2e-sandbox", os.fsencode(root), b"tmpfs", _MS_NOSUID | _MS_NODEV, options) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"cannot mount the sandbox's tmpfs on {root}: {os.strerror(errno)}")
    _MOUNTED.add(str(root))


def _unmount(root: Path) -> None:
    if str(root) in _MOUNTED:
        libc, _ = _libc()
        libc.umount2(os.fsencode(root), _MNT_DETACH)
        _MOUNTED.discard(str(root))


def unmount_all() -> None:
    """Every sandbox tmpfs this process mounted (session end)."""
    for root in sorted(_MOUNTED):
        _unmount(Path(root))


def _size_limited() -> bool:
    from . import confine

    return confine.available()


def make_sandbox(parent: Path, *, git: bool = True, size_mib: int | None = None) -> Sandbox:
    """A fresh sandbox under ``parent`` (a pytest tmp_path); a size-limited tmpfs where
    confined runs are available."""
    parent.mkdir(parents=True, exist_ok=True)  # fs-ok: a new sandbox's parent, before any run
    root = Path(
        tempfile.mkdtemp(prefix="gt-e2e-", dir=parent)
    ).resolve()  # fs-ok: a new sandbox under the test's tmp_path
    limit = None
    if _size_limited():
        limit = size_mib or SANDBOX_MIB
        _mount_tmpfs(root, limit)
    sandbox = Sandbox(root, size_mib=limit)
    for directory in (sandbox.home, sandbox.project, sandbox.tmp):
        directory.mkdir(parents=True)  # fs-ok: a new sandbox's directories, before any run
    for name in ("config", "data", "state", "cache", "runtime"):
        sandbox.xdg(name).mkdir(parents=True, mode=0o700)  # fs-ok: a new sandbox's directories, before any run
    if git:
        env = sandbox.env()
        for args in (
            ["init", "-q", "-b", "main"],
            ["config", "user.email", "e2e@example.invalid"],
            ["config", "user.name", "e2e"],
        ):
            subprocess.run(
                ["git", *args],
                cwd=sandbox.project,
                env=env,
                check=True,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
    return sandbox


def remove_sandbox(sandbox: Sandbox) -> None:
    """Remove a sandbox the suite created; refuses anything that is not one."""
    root = sandbox.root
    if not root.name.startswith("gt-e2e-") or root.is_symlink():
        raise ValueError("not an e2e sandbox")
    if str(root) in _MOUNTED:
        _unmount(root)  # a tmpfs: unmounting it drops its contents
        root.rmdir()  # fs-ok: the now empty mount point the suite made
        return
    shutil.rmtree(
        root, ignore_errors=sys.platform == "win32"
    )  # fs-ok: removing a sandbox the suite made; rmtree never follows links
