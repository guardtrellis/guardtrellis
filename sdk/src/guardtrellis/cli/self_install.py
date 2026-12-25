"""``guardtrellis self-install --manifest-sha256 HEX [--prefix DIR] [--json] [--dry-run |
--check]``: put this standalone binary at delivery's stable path, so hooks name a path that
survives updates.

The VS Code extension carries the one-folder binary inside its versioned folder, which VS
Code deletes on every update. Hooks must never name that folder. The extension runs this
command with the bundled binary and the SHA-256 of its build manifest
(``guardtrellis-manifest.json``, written by the build: every file of the one-folder build
with its SHA-256; ``guardtrellis.delivery``). The binary copies its own build into the
layout install.sh and install.ps1 use, and hooks then name the stable path:

- ``<prefix>/versions/<version>.<six random characters>/``: the copy, with an
  ``install-receipt.json`` (``tool`` is ``guardtrellis self-install``, ``source``
  ``bundled``; the attestation state is ``editor-package``: the build came inside the editor
  extension, checked file by file against the manifest it was built with, and no release
  attestation was checked; doctor reports it as ``unknown``, and ``doctor
  --verify-attestation`` checks it);
- ``<prefix>/bin/guardtrellis``: a symbolic link to ``../versions/<copy>/guardtrellis``,
  switched with one rename (macOS, Linux); on Windows ``<prefix>\\current``, a directory
  junction retargeted in place, so ``<prefix>\\current\\guardtrellis.exe`` never stops
  resolving.

The default prefix is install.sh's (``${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis``)
and install.ps1's (``%LOCALAPPDATA%\\Programs\\GuardTrellis``).

Rules:

- every file of the bundle must match the manifest, and the manifest ``--manifest-sha256``;
  so must every file of the copy, which must also answer ``version --json`` with this
  binary's version;
- the whole command holds an exclusive lock (``<prefix>/.self-install.lock``, never
  followed if it is a link; released by the system if the process dies), and decides only
  under it, so concurrent runs (every VS Code window after an update) take turns;
- it manages the stable path only when it is empty or a copy it made itself points at it:
  a GuardTrellis CLI the user installed another way (install.sh, install.ps1) is left as it
  is (``foreign``), whatever its version;
- nothing under the prefix is written through a link: ``versions`` and ``bin`` must be real
  directories, and the stable path must be absent or a link (junction) in exactly the form
  this layout makes; anything else is refused, never replaced;
- the switch happens once, after every check, and only if the stable path still points
  where it did when the command decided; if it fails, the old version stays in place and
  the new copy is removed;
- an installed copy of the same version and manifest is left as it is (``unchanged``), and
  a newer installed version is kept (``kept``): an editor update never downgrades;
- after the switch, cleanup is best effort: of the copies this command made, it keeps the
  new one and the one the stable path pointed at before, and never removes the copy the
  stable path points at now, nor any copy it did not make (one without its receipt may be
  an install in progress).

``--dry-run`` checks the bundle and says what would happen (``would-install``,
``unchanged``, ``kept`` or ``foreign``) without writing anything. ``--check`` only checks
the bundle against the manifest (``intact``).

Exit status: 0 done (any status above); 1 refused; 2 usage error; 3 I/O error. The stable
path goes to stdout alone (or a JSON object with ``--json``: ``status``, ``stable_path``,
``version`` (the version at the stable path afterwards), ``bundled_version`` and
``previous_version``); messages go to stderr.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from .. import delivery
from ._hostconfig import Refused

_USAGE = (
    "usage: guardtrellis self-install --manifest-sha256 HEX [--prefix DIR] [--json] "
    "[--dry-run | --check]\n"
)
TOOL = "guardtrellis self-install"
SOURCE = "bundled"
RECEIPT_NAME = delivery.RECEIPT_NAME
LOCK_NAME = ".self-install.lock"
LOCK_TIMEOUT_SECONDS = 60.0
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SUFFIX = re.compile(r"[0-9A-Za-z]{6}")
# PEP 440's public version scheme, as far as releases use it: N(.N)*[{a|b|rc}N][.postN][.devN].
_VERSION = re.compile(
    r"v?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>\d*))?"
    r"(?:[-_.]?(?:post|rev|r)[-_.]?(?P<post>\d*))?"
    r"(?:[-_.]?dev[-_.]?(?P<dev>\d*))?"
    r"(?:\+[0-9a-z.]+)?",
)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
VERSION_TIMEOUT_SECONDS = 30

VersionOf = Callable[[Path], "str | None"]
# The one rename that switches the stable link; a module name so tests can make it fail.
_replace = os.replace


class Junctions(Protocol):
    """Directory junction operations (Windows); tests pass a stand-in."""

    def is_junction(self, path: Path) -> bool: ...

    def target(self, path: Path) -> Path | None: ...

    def create(self, path: Path, target: Path) -> None: ...

    def retarget(self, path: Path, target: Path) -> None: ...


@dataclass(frozen=True)
class Layout:
    prefix: Path
    windows: bool

    @property
    def executable(self) -> str:
        return "guardtrellis.exe" if self.windows else "guardtrellis"

    @property
    def versions(self) -> Path:
        return self.prefix / "versions"

    @property
    def switch(self) -> Path:
        """What the one switch changes: the stable link, or the ``current`` junction."""
        return self.prefix / "current" if self.windows else self.prefix / "bin" / self.executable

    @property
    def stable(self) -> Path:
        """The path hooks name."""
        return self.switch / self.executable if self.windows else self.switch


@dataclass(frozen=True)
class Outcome:
    # installed | unchanged | kept | foreign | would-install
    status: str
    stable: Path
    # The version at the stable path afterwards (for kept and foreign: the one kept; None
    # when a foreign install's version is not known), and the bundled one.
    version: str | None
    bundled_version: str
    previous_version: str | None = None
    copy: Path | None = field(default=None, repr=False)


def default_prefix(environ: Mapping[str, str], home: Path, windows: bool) -> Path:
    from ._hostconfig import delivery_prefix

    return delivery_prefix(environ, home, windows)


def _version_key(text: str) -> tuple[Any, ...] | None:
    match = _VERSION.fullmatch(text.strip().lower())
    if match is None:
        return None
    release = [int(part) for part in match["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre, post, dev = match["pre"], match["post"], match["dev"]
    if pre is not None:
        pre_key: tuple[int, int] = (_PRE_RANK[pre], int(match["pre_n"] or 0))
    elif dev is not None and post is None:
        pre_key = (-1, 0)  # X.devN comes before X's pre-releases
    else:
        pre_key = (3, 0)  # a final release
    post_key = -1 if post is None else int(post or 0)
    dev_key = float("inf") if dev is None else float(dev or 0)
    return (tuple(release), pre_key, post_key, dev_key)


def newer(candidate: str, than: str) -> bool:
    """Whether version ``candidate`` is newer than ``than`` in PEP 440 order (pre-releases
    before the release, post-releases after it). Anything unreadable is never newer."""
    first, second = _version_key(candidate), _version_key(than)
    if first is None or second is None:
        return False
    return first > second


def _regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _real_directory(path: Path, what: str) -> bool:
    """True when ``path`` is a real directory, False when it is absent; Refused otherwise."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode) or _is_reparse(info):
        raise Refused(f"{path} ({what}) is a link or junction; refusing to install through it")
    if not stat.S_ISDIR(info.st_mode):
        raise Refused(f"{path} ({what}) is not a directory; move it away and re-run")
    return True


def _is_reparse(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _mkdir(path: Path, what: str) -> None:
    if not _real_directory(path, what):
        os.mkdir(path)
        _real_directory(path, what)  # created by us, still not a link


# --- Windows junctions ---------------------------------------------------------------------


class WindowsJunctions:
    """NTFS directory junctions. ``retarget`` rewrites the junction's reparse data in place
    (FSCTL_SET_REPARSE_POINT), as install.ps1 does, so paths through it never stop
    resolving."""

    def is_junction(self, path: Path) -> bool:
        try:
            info = os.lstat(path)
        except OSError:
            return False
        tag = getattr(info, "st_reparse_tag", 0)
        return bool(tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003))

    def target(self, path: Path) -> Path | None:
        if not self.is_junction(path):
            return None
        text = os.readlink(path)
        for prefix in ("\\\\?\\", "\\??\\"):
            if text.startswith(prefix):
                text = text[len(prefix) :]
        return Path(text)

    def create(self, path: Path, target: Path) -> None:
        import _winapi  # type: ignore[import-not-found,unused-ignore]

        _winapi.CreateJunction(str(target), str(path))  # type: ignore[attr-defined,unused-ignore]

    def retarget(self, path: Path, target: Path) -> None:  # pragma: no cover - Windows only
        import ctypes
        from ctypes import wintypes

        full = os.path.abspath(target)
        substitute = ("\\??\\" + full).encode("utf-16-le")
        printed = full.encode("utf-16-le")
        length = 8 + len(substitute) + 2 + len(printed) + 2
        buffer = bytearray(8 + length)
        buffer[0:4] = (0xA0000003).to_bytes(4, "little")  # IO_REPARSE_TAG_MOUNT_POINT
        buffer[4:6] = length.to_bytes(2, "little")
        buffer[8:10] = (0).to_bytes(2, "little")
        buffer[10:12] = len(substitute).to_bytes(2, "little")
        buffer[12:14] = (len(substitute) + 2).to_bytes(2, "little")
        buffer[14:16] = len(printed).to_bytes(2, "little")
        buffer[16 : 16 + len(substitute)] = substitute
        start = 16 + len(substitute) + 2
        buffer[start : start + len(printed)] = printed
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]  # fmt: skip
        kernel32.DeviceIoControl.restype = wintypes.BOOL
        kernel32.DeviceIoControl.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
        ]  # fmt: skip
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.CreateFileW(
            str(path), 0x40000000, 7, None, 3, 0x02000000 | 0x00200000, None
        )
        if handle in (None, wintypes.HANDLE(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined,unused-ignore]
        try:
            returned = wintypes.DWORD()
            data = (ctypes.c_char * len(buffer)).from_buffer(buffer)
            if not kernel32.DeviceIoControl(
                handle, 0x000900A4, data, len(buffer), None, 0, ctypes.byref(returned), None
            ):
                raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined,unused-ignore]
        finally:
            kernel32.CloseHandle(handle)


# --- the layout as it is now ---------------------------------------------------------------


def _current_copy(layout: Layout, junctions: Junctions | None) -> Path | None:
    """The copy the stable path points at now, or None when there is no stable path yet.
    Refused when what is there is not in the form this layout makes."""
    versions = layout.versions
    switch = layout.switch
    if layout.windows:
        assert junctions is not None
        try:
            os.lstat(switch)
        except FileNotFoundError:
            return None
        target = junctions.target(switch) if junctions.is_junction(switch) else None
        if target is None or os.path.normcase(str(target.parent)) != os.path.normcase(
            str(versions)
        ):
            raise Refused(f"{switch} is not a junction this layout made; move it away and re-run")
        return target
    try:
        info = os.lstat(switch)
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(info.st_mode):
        raise Refused(f"{switch} exists and is not a link this layout made; move it away")
    text = os.readlink(switch)
    parts = text.split("/")
    if (
        len(parts) != 4
        or parts[:2] != ["..", "versions"]
        or parts[2] in ("", ".", "..")
        or parts[3] != layout.executable
    ):
        raise Refused(f"{switch} is not a link this layout made; move it away and re-run")
    if os.path.isdir(switch):
        raise Refused(f"{switch} points at a directory, not a binary; move it away and re-run")
    return versions / parts[2]


def _receipt(copy: Path) -> dict[str, Any] | None:
    try:
        with (copy / RECEIPT_NAME).open("rb") as handle:
            raw = handle.read(64 * 1024)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# --- copying ---------------------------------------------------------------------------------


def _fresh_copy_dir(layout: Layout, version: str) -> Path:
    for _ in range(32):
        candidate = layout.versions / f"{version}.{secrets.token_hex(3)}"
        try:
            os.mkdir(candidate, 0o755)
        except FileExistsError:
            continue
        return candidate
    raise Refused(f"cannot create a fresh directory in {layout.versions}")


def _check_links_stay_inside(root: Path) -> None:
    real_root = os.path.realpath(root)
    for directory, dirs, names in os.walk(root):
        for name in [*dirs, *names]:
            path = Path(directory) / name
            if path.is_symlink():
                resolved = os.path.realpath(path)
                if not (resolved + os.sep).startswith(real_root + os.sep):
                    raise Refused(
                        f"the bundle holds a link that points outside it ({path.name}); "
                        "refusing to install"
                    )


def _make_modes_safe(root: Path) -> None:
    if os.name == "nt":
        return
    unsafe = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | stat.S_IWGRP | stat.S_IWOTH
    for directory, dirs, names in os.walk(root):
        for name in [*dirs, *names]:
            path = Path(directory) / name
            info = os.lstat(path)
            if not stat.S_ISLNK(info.st_mode) and info.st_mode & unsafe:
                os.chmod(path, stat.S_IMODE(info.st_mode) & ~unsafe)


def _write_receipt(copy: Path, fields: Mapping[str, Any]) -> None:
    # A fresh file (O_EXCL) renamed into place: nothing is written through a link.
    handle, temporary = tempfile.mkstemp(prefix=".receipt.", dir=copy)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(dict(fields), indent=2) + "\n")
        os.chmod(temporary, 0o644)
        os.replace(temporary, copy / RECEIPT_NAME)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise


def _remove_copy(layout: Layout, copy: Path) -> None:
    """rmtree a directory this command made directly under versions/, never a link."""
    if copy.parent != layout.versions or copy.is_symlink() or not copy.is_dir():
        return
    shutil.rmtree(copy)


def _same(a: Path | None, b: Path | None) -> bool:
    if a is None or b is None:
        return a is b
    return os.path.normcase(str(a)) == os.path.normcase(str(b))


def _still(layout: Layout, junctions: Junctions | None, decided: Path | None) -> None:
    """Right before the switch: the stable path still points where it did when this run
    decided (another installer that takes no lock, such as install.sh, may have moved it)."""
    if not _same(_current_copy(layout, junctions), decided):
        raise Refused(f"{layout.switch} changed while installing; nothing was switched")


def _switch(layout: Layout, copy: Path, junctions: Junctions | None, decided: Path | None) -> None:
    if layout.windows:
        assert junctions is not None
        _still(layout, junctions, decided)
        if os.path.lexists(layout.switch):
            junctions.retarget(layout.switch, copy)
        else:
            junctions.create(layout.switch, copy)
        now = junctions.target(layout.switch)
        if now is None or not _same(now, copy):
            raise Refused(f"{layout.switch} did not switch to {copy.name}")
        return
    bin_dir = layout.switch.parent
    _mkdir(bin_dir, "bin")
    link_dir = Path(tempfile.mkdtemp(prefix=".link.", dir=bin_dir))
    target = f"../versions/{copy.name}/{layout.executable}"
    try:
        os.symlink(target, link_dir / layout.executable)
        _still(layout, junctions, decided)
        # One rename(2) over our old link: a hook sees the old binary or the new one.
        _replace(link_dir / layout.executable, layout.switch)
    finally:
        if os.path.lexists(link_dir / layout.executable):
            os.unlink(link_dir / layout.executable)
        os.rmdir(link_dir)
    if os.readlink(layout.switch) != target:
        raise Refused(f"{layout.switch} did not switch to {copy.name}")


def _ours(copy: Path) -> bool:
    """A copy this command made: its receipt says so."""
    receipt = _receipt(copy)
    return receipt is not None and receipt.get("tool") == TOOL and receipt.get("source") == SOURCE


def _clean_up(layout: Layout, junctions: Junctions | None, keep: Sequence[Path]) -> None:
    """Best effort, after the switch: remove the copies this command made, except those in
    ``keep`` and the one the stable path points at now. A copy without this command's
    receipt (another installer's, or an install in progress) is never touched."""
    try:
        pointed = _current_copy(layout, junctions)
        entries = list(layout.versions.iterdir())
    except (Refused, OSError):
        return
    kept = [*keep, *([pointed] if pointed is not None else [])]
    for copy in entries:
        if any(_same(copy, item) for item in kept):
            continue
        version, _, suffix = copy.name.rpartition(".")
        if not version or not _SUFFIX.fullmatch(suffix):
            continue
        if copy.is_symlink() or not copy.is_dir() or not _ours(copy):
            continue
        with contextlib.suppress(OSError):
            _remove_copy(layout, copy)


# --- the lock ------------------------------------------------------------------------------


def _try_lock(fd: int, windows: bool) -> bool:
    try:
        if windows:  # pragma: no cover - Windows only
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined,unused-ignore]
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined,unused-ignore]
    except OSError as error:
        if error.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK, errno.EDEADLK):
            return False
        raise
    return True


def _unlock(fd: int, windows: bool) -> None:
    if windows:  # pragma: no cover - Windows only
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined,unused-ignore]
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)  # type: ignore[attr-defined,unused-ignore]


@contextlib.contextmanager
def locked(layout: Layout, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Hold ``<prefix>/.self-install.lock`` exclusively, waiting up to ``timeout`` seconds.
    The file is never followed if it is a link; the system releases the lock when the
    holder exits, however it exits, so a crash leaves no stale lock."""
    path = layout.prefix / LOCK_NAME
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    if info is not None and (
        stat.S_ISLNK(info.st_mode) or _is_reparse(info) or not stat.S_ISREG(info.st_mode)
    ):
        raise Refused(f"{path} is a link or not a regular file; refusing to use it")
    flags = os.O_RDWR | os.O_CREAT
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise Refused(f"{path} is a link; refusing to use it") from None
        raise
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (
            info is not None and (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
        ):
            raise Refused(f"{path} changed while it was opened; refusing to use it")
        if hasattr(os, "getuid") and opened.st_uid != os.getuid():
            raise Refused(f"{path} belongs to another user; refusing to use it")
        deadline = time.monotonic() + timeout
        while not _try_lock(fd, os.name == "nt"):
            if time.monotonic() >= deadline:
                raise Refused(
                    f"another self-install has held {path} for {timeout:g} s; try again later"
                )
            time.sleep(0.05)
        try:
            yield
        finally:
            _unlock(fd, os.name == "nt")
    finally:
        os.close(fd)


def _run_version(executable: Path) -> str | None:
    try:
        proc = subprocess.run(
            [str(executable), "version", "--json"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=VERSION_TIMEOUT_SECONDS,
            cwd=executable.parent,
        )
        data = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    version = data.get("version") if proc.returncode == 0 and isinstance(data, dict) else None
    return version if isinstance(version, str) else None


def check_bundle(executable: Path, expected_manifest: str) -> delivery.Manifest:
    """The bundle around ``executable``: every file as its manifest lists it, and the
    manifest the one with SHA-256 ``expected_manifest``. Refused otherwise."""
    expected = expected_manifest.lower()
    if not _SHA256.fullmatch(expected):
        raise Refused("--manifest-sha256 must be the build manifest's SHA-256 (64 hex digits)")
    source = executable.parent
    if os.path.lexists(source / RECEIPT_NAME):
        raise Refused(f"the bundle already holds {RECEIPT_NAME}; refusing to install")
    try:
        manifest = delivery.verify_build(source, expected)
    except delivery.ManifestError as error:
        raise Refused(f"the bundle does not check out: {error}; refusing to install") from None
    if not _regular_file(executable) or executable.name not in manifest.files:
        raise Refused(f"the build manifest does not list {executable.name}; refusing to install")
    _check_links_stay_inside(source)
    return manifest


def _decide(
    layout: Layout, junctions: Junctions | None, version: str, expected: str
) -> tuple[Outcome | None, Path | None, str | None]:
    """What the layout holds now: an outcome when nothing is to be written, else None, with
    the copy the stable path points at (None when empty) and its version."""
    if not layout.windows:
        _real_directory(layout.switch.parent, "bin")
    current = _current_copy(layout, junctions)
    if current is None:
        return None, None, None
    if not os.path.lexists(current):
        # A stable path in this layout's form whose copy is gone: nothing to protect.
        return None, current, None
    receipt = _receipt(current)
    recorded = receipt.get("version") if receipt else None
    previous = recorded if isinstance(recorded, str) else None
    if not _ours(current):
        # install.sh, install.ps1 or anything else: the user's install, never replaced.
        return (
            Outcome("foreign", layout.stable, previous, version, previous, current),
            current,
            previous,
        )
    if previous is not None and _regular_file(current / layout.executable):
        if newer(previous, version):
            return (
                Outcome("kept", layout.stable, previous, version, previous, current),
                current,
                previous,
            )
        if (
            previous == version
            and receipt is not None
            and receipt.get("manifest_sha256") == expected
        ):
            try:
                delivery.verify_build(current, expected)
            except delivery.ManifestError:
                pass  # damaged: replaced below
            else:
                return (
                    Outcome("unchanged", layout.stable, version, version, previous, current),
                    current,
                    previous,
                )
    return None, current, previous


def self_install(
    executable: Path,
    *,
    expected_manifest: str,
    version: str,
    target: str,
    layout: Layout,
    version_of: VersionOf = _run_version,
    junctions: Junctions | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    dry_run: bool = False,
    lock_timeout: float = LOCK_TIMEOUT_SECONDS,
) -> Outcome:
    """Place the one-folder build around ``executable`` at the stable path. Refused when
    anything does not check out; the stable path is then as it was."""
    expected = expected_manifest.lower()
    manifest = check_bundle(executable, expected)
    if layout.windows and junctions is None:
        junctions = WindowsJunctions()
    _real_directory(layout.prefix, "prefix")
    _real_directory(layout.versions, "versions")
    if dry_run:
        decided, _, previous = _decide(layout, junctions, version, expected)
        return decided or Outcome("would-install", layout.stable, version, version, previous)

    layout.prefix.mkdir(parents=True, exist_ok=True)
    _real_directory(layout.prefix, "prefix")
    with locked(layout, lock_timeout):
        # Decided only under the lock: a run that waited sees what the other one did.
        decided, current, previous = _decide(layout, junctions, version, expected)
        if decided is not None:
            return decided
        _mkdir(layout.versions, "versions")
        copy = _fresh_copy_dir(layout, version)
        try:
            shutil.copytree(executable.parent, copy, symlinks=True, dirs_exist_ok=True)
            _check_links_stay_inside(copy)
            _make_modes_safe(copy)
            try:
                delivery.verify_build(copy, expected)
            except delivery.ManifestError as error:
                raise Refused(
                    f"the copy does not check out: {error}; refusing to install"
                ) from None
            reported = version_of(copy / layout.executable)
            if reported != version:
                raise Refused(
                    f"the copied binary does not report version {version}; refusing to install"
                )
            _write_receipt(
                copy,
                {
                    "schema": 1,
                    "tool": TOOL,
                    "version": version,
                    "target": target,
                    "binary_sha256": manifest.files[layout.executable],
                    "manifest_sha256": expected,
                    "attestation": {"state": "editor-package", "method": "manifest-sha256"},
                    "source": SOURCE,
                    "stable_path": str(layout.stable),
                    "installed_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
            )
            _switch(layout, copy, junctions, current)
        except BaseException:
            _remove_copy(layout, copy)
            raise
        # The switch is done: nothing after it may turn the install into a failure. The
        # previous version stays (a hook may still be running it); a replaced copy of this
        # same version does not.
        keep = [copy] if current is None or previous == version else [copy, current]
        _clean_up(layout, junctions, keep)
    return Outcome("installed", layout.stable, version, version, previous, copy)


# --- the command ----------------------------------------------------------------------------


@dataclass(frozen=True)
class _Args:
    manifest: str
    prefix: Path | None
    as_json: bool
    mode: str  # install | dry-run | check


def _parse(args: Sequence[str]) -> _Args:
    manifest: str | None = None
    prefix: Path | None = None
    as_json = False
    mode = "install"
    items = list(args)
    while items:
        item = items.pop(0)
        if item == "--json":
            as_json = True
        elif item in ("--dry-run", "--check") and mode == "install":
            mode = item[2:]
        elif item == "--manifest-sha256" and items and manifest is None:
            manifest = items.pop(0)
        elif item == "--prefix" and items and prefix is None:
            prefix = Path(items.pop(0))
            if not prefix.is_absolute():
                raise ValueError("--prefix")
        else:
            raise ValueError(item)
    if manifest is None:
        raise ValueError("--manifest-sha256")
    return _Args(manifest, prefix, as_json, mode)


def main(args: Sequence[str]) -> int:
    try:
        parsed = _parse(args)
    except ValueError:
        sys.stderr.write(_USAGE)
        return 2
    if not getattr(sys, "frozen", False):
        sys.stderr.write(
            "guardtrellis self-install: only a standalone (frozen) guardtrellis binary copies "
            "itself; this one runs from a Python installation\n"
        )
        return 1
    from .. import __version__
    from .._semver import to_semver
    from ._delivery import target

    executable = Path(os.path.abspath(sys.executable))
    windows = sys.platform == "win32"
    version = to_semver(__version__)
    layout = Layout(parsed.prefix or default_prefix(os.environ, Path.home(), windows), windows)
    try:
        if parsed.mode == "check":
            manifest = check_bundle(executable, parsed.manifest)
            body: dict[str, Any] = {
                "status": "intact",
                "bundled_version": version,
                "manifest_sha256": manifest.digest,
                "files": len(manifest.files),
            }
            sys.stdout.write(json.dumps(body) + "\n" if parsed.as_json else "intact\n")
            return 0
        outcome = self_install(
            executable,
            expected_manifest=parsed.manifest,
            version=version,
            target=target(),
            layout=layout,
            dry_run=parsed.mode == "dry-run",
        )
    except Refused as refused:
        sys.stderr.write(f"guardtrellis self-install: {refused}\n")
        return 1
    except OSError as error:
        sys.stderr.write(f"guardtrellis self-install: {error.strerror or 'I/O error'}\n")
        return 3
    if parsed.as_json:
        body = {
            "status": outcome.status,
            "stable_path": str(outcome.stable),
            "version": outcome.version,
            "bundled_version": outcome.bundled_version,
            "previous_version": outcome.previous_version,
        }
        sys.stdout.write(json.dumps(body) + "\n")
    else:
        shown = outcome.version or "unknown version"
        sys.stderr.write(f"guardtrellis self-install: {outcome.status} ({shown})\n")
        sys.stdout.write(f"{outcome.stable}\n")
    return 0
