"""Session guard: the delivery tests must not change anything outside their temp dirs (WS1.5).

`system_guard` snapshots system paths and the real HOME before the session and compares
after; any change fails the session with the paths that changed. `isolated_environment`
then points HOME, the XDG directories, the npm cache and tempfile at a session temp dir,
so tools the tests start (npx, npm, pwsh, the scripts themselves) never write to the real
HOME.

The snapshot covers what the tests could plausibly touch: every tool the sandboxes link or
fake (and what it resolves to), the directories they live in (entry names), /etc's top
level, the locations the installers and the .pkg default to, and in the real HOME the shell
and tool rc files and the directories npm, PowerShell and the installers write by default.
GT_GUARD_EXTRA (os.pathsep-separated) adds paths, which the guard's own test uses to watch a
fake system directory. This machine may be shared: a change by another process to a watched
path also fails the session, and the message names the path.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
from collections.abc import Iterable, Iterator
from pathlib import Path

import pytest

REAL_HOME = Path(os.path.expanduser("~"))
SYSTEM_DIRS = ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"]
TOOLS = [
    "awk", "cat", "chmod", "cp", "date", "dirname", "find", "grep", "gzip", "id", "ln", "ls",
    "mkdir", "mktemp", "mv", "openssl", "readlink", "rm", "sed", "sha256sum", "shasum", "tar",
    "tr", "uname", "sysctl", "ldd", "gh", "cosign", "curl", "wget", "sh", "dash", "bash",
    "ruby", "node", "npm", "npx", "pwsh", "powershell.exe", "shellcheck", "python3",
]  # fmt: skip
# Not the whole HOME: agents and shells on a shared machine write their own state there.
HOME_FILES = [
    ".profile", ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".npmrc", ".gitconfig",
    ".curlrc", ".wgetrc",
]  # fmt: skip
HOME_DIRS = [
    ".local/share/guardtrellis", ".local/bin", ".local/share/powershell", ".cache/powershell",
    ".config/powershell", ".npm", ".npm/_logs", ".npm/_npx", ".config/gh", ".sigstore",
    "AppData/Local/Programs/GuardTrellis", "AppData/Local/npm-cache",
]  # fmt: skip
_HASH_LIMIT = 16 * 1024 * 1024


def _watched() -> list[Path]:
    paths: set[Path] = set()
    for name in TOOLS:
        for found in (shutil.which(name, path=os.pathsep.join(SYSTEM_DIRS)), shutil.which(name)):
            if found:
                paths.add(Path(found))
                paths.add(Path(os.path.realpath(found)))
    paths.update(Path(d) for d in SYSTEM_DIRS)
    paths.update(Path(p) for p in ("/etc", "/etc/paths.d", "/usr/local", "/usr/local/guardtrellis"))
    etc = Path("/etc")
    if etc.is_dir():
        paths.update(p for p in etc.iterdir() if p.is_file() and not p.is_symlink())
    paths.update(REAL_HOME / f for f in HOME_FILES)
    paths.update(REAL_HOME / d for d in HOME_DIRS)
    for extra in os.environ.get("GT_GUARD_EXTRA", "").split(os.pathsep):
        if extra:
            root = Path(extra)
            paths.add(root)
            if root.is_dir():
                paths.update(root.rglob("*"))
    return sorted(paths)


def _state(path: Path) -> tuple[object, ...]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ("missing",)
    except OSError as error:
        return ("unreadable", error.errno)
    if stat.S_ISLNK(info.st_mode):
        return ("link", os.readlink(path), info.st_uid)
    if stat.S_ISDIR(info.st_mode):
        try:
            names = tuple(sorted(os.listdir(path)))
        except OSError as error:
            names = ("<unlistable>", str(error.errno))
        return ("dir", stat.S_IMODE(info.st_mode), info.st_uid, names)
    digest = ""
    if stat.S_ISREG(info.st_mode) and info.st_size <= _HASH_LIMIT:
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            digest = "<unreadable>"
    return ("file", stat.S_IMODE(info.st_mode), info.st_uid, info.st_size, info.st_mtime_ns, digest)


State = dict[str, tuple[object, ...]]


def snapshot(paths: Iterable[Path]) -> State:
    return {str(path): _state(path) for path in paths}


def changes(before: State, after: State) -> list[str]:
    found = []
    for path in sorted(set(before) | set(after)):
        old, new = before.get(path, ("unwatched",)), after.get(path, ("unwatched",))
        if old != new:
            found.append(f"{path}: {old[0]} -> {new[0]}")
    return found


@pytest.fixture(scope="session", autouse=True)
def system_guard() -> Iterator[None]:
    watched = _watched()
    before = snapshot(watched)
    yield
    # Re-read the same paths, plus anything new under GT_GUARD_EXTRA.
    after = snapshot(sorted(set(watched) | set(_watched())))
    for path in set(after) - set(before):
        before[path] = ("missing",)
    changed = changes(before, after)
    if changed:
        pytest.fail(
            "the delivery tests changed paths outside their temp dirs:\n  " + "\n  ".join(changed),
            pytrace=False,
        )


@pytest.fixture(scope="session", autouse=True)
def isolated_environment(
    system_guard: None, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Path]:
    home = tmp_path_factory.mktemp("home")
    temp = tmp_path_factory.mktemp("tmp")
    patch = pytest.MonkeyPatch()
    patch.setenv("HOME", str(home))
    for name, sub in (
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_CONFIG_HOME", ".config"),
    ):
        patch.setenv(name, str(home / sub))
    patch.setenv("npm_config_cache", str(home / ".npm"))
    patch.setenv("npm_config_update_notifier", "false")
    real_npmrc = REAL_HOME / ".npmrc"
    if real_npmrc.is_file():  # proxy and CA settings: read, never written
        patch.setenv("npm_config_userconfig", str(real_npmrc))
    patch.setenv("POWERSHELL_TELEMETRY_OPTOUT", "1")
    patch.setenv("POWERSHELL_UPDATECHECK", "Off")
    patch.setenv("TMPDIR", str(temp))
    patch.setattr(tempfile, "tempdir", str(temp))
    try:
        yield home
    finally:
        patch.undo()
