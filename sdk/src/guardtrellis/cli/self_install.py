"""``guardtrellis self-install --sha256 HEX [--prefix DIR] [--json]``: put this standalone
binary at delivery's stable path, so hooks name a path that survives updates.

The VS Code extension carries the one-folder binary inside its versioned folder, which VS
Code deletes on every update. Hooks must never name that folder. The extension runs this
command with the bundled binary and the SHA-256 it was built with; the binary copies its own
one-folder build into the layout install.sh and install.ps1 use, and hooks then name the
stable path:

- ``<prefix>/versions/<version>.<six random characters>/``: the copy, with an
  ``install-receipt.json`` (``tool`` is ``guardtrellis self-install``; the attestation state
  is ``editor-package``: the binary came inside the editor extension, checked against the
  SHA-256 it was built with, and no release attestation was checked; doctor reports it as
  ``unknown``, and ``doctor --verify-attestation`` checks it);
- ``<prefix>/bin/guardtrellis``: a symbolic link to ``../versions/<copy>/guardtrellis``,
  switched with one rename (macOS, Linux); on Windows ``<prefix>\\current``, a directory
  junction retargeted in place, so ``<prefix>\\current\\guardtrellis.exe`` never stops
  resolving.

The default prefix is install.sh's (``${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis``)
and install.ps1's (``%LOCALAPPDATA%\\Programs\\GuardTrellis``).

Rules, as in the install scripts:

- the running executable must match ``--sha256``, and so must the copy;
- the copy must answer ``version --json`` with this binary's version;
- nothing under the prefix is written through a link: ``versions`` and ``bin`` must be real
  directories, and the stable path must be absent or a link (junction) in exactly the form
  this layout makes; anything else is refused, never replaced;
- the switch happens once, after every check; if it fails, the old version stays in place
  and the new copy is removed;
- an installed copy of the same version and SHA-256 is left as it is (``unchanged``), and a
  newer installed version is kept (``kept``): an editor update never downgrades a CLI the
  user installed;
- older copies of the same version are removed after the switch; other versions stay.

Exit status: 0 installed, unchanged or kept; 1 refused; 2 usage error; 3 I/O error. The
stable path goes to stdout alone (or a JSON object with ``--json``); messages go to stderr.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from ._hostconfig import Refused

_USAGE = "usage: guardtrellis self-install --sha256 HEX [--prefix DIR] [--json]\n"
TOOL = "guardtrellis self-install"
RECEIPT_NAME = "install-receipt.json"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SUFFIX = re.compile(r"[0-9A-Za-z]{6}")
_VERSION_PREFIX = re.compile(r"\d+(?:\.\d+)*")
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
    status: str  # installed | unchanged | kept
    stable: Path
    version: str
    previous_version: str | None = None
    copy: Path | None = field(default=None, repr=False)


def default_prefix(environ: Mapping[str, str], home: Path, windows: bool) -> Path:
    from ._hostconfig import delivery_prefix

    return delivery_prefix(environ, home, windows)


def newer(candidate: str, than: str) -> bool:
    """Whether version ``candidate`` is numerically newer than ``than`` (dotted numbers;
    anything unreadable is never newer)."""
    first, second = _VERSION_PREFIX.match(candidate), _VERSION_PREFIX.match(than)
    if first is None or second is None:
        return False
    return tuple(map(int, first.group().split("."))) > tuple(map(int, second.group().split(".")))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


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


def _switch(layout: Layout, copy: Path, junctions: Junctions | None, had_current: bool) -> None:
    if layout.windows:
        assert junctions is not None
        if had_current:
            junctions.retarget(layout.switch, copy)
        else:
            junctions.create(layout.switch, copy)
        now = junctions.target(layout.switch)
        if now is None or os.path.normcase(str(now)) != os.path.normcase(str(copy)):
            raise Refused(f"{layout.switch} did not switch to {copy.name}")
        return
    bin_dir = layout.switch.parent
    _mkdir(bin_dir, "bin")
    link_dir = Path(tempfile.mkdtemp(prefix=".link.", dir=bin_dir))
    target = f"../versions/{copy.name}/{layout.executable}"
    try:
        os.symlink(target, link_dir / layout.executable)
        _current_copy(layout, junctions)  # still ours right before the switch
        # One rename(2) over our old link: a hook sees the old binary or the new one.
        _replace(link_dir / layout.executable, layout.switch)
    finally:
        if os.path.lexists(link_dir / layout.executable):
            os.unlink(link_dir / layout.executable)
        os.rmdir(link_dir)
    if os.readlink(layout.switch) != target:
        raise Refused(f"{layout.switch} did not switch to {copy.name}")


def _remove_older_copies(layout: Layout, version: str, keep: Path) -> None:
    for copy in layout.versions.iterdir():
        name = copy.name
        if copy == keep or not name.startswith(f"{version}."):
            continue
        if not _SUFFIX.fullmatch(name[len(version) + 1 :]):
            continue
        if copy.is_dir() and not copy.is_symlink():
            _remove_copy(layout, copy)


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


def self_install(
    executable: Path,
    *,
    expected_sha256: str,
    version: str,
    target: str,
    layout: Layout,
    version_of: VersionOf = _run_version,
    junctions: Junctions | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> Outcome:
    """Place the one-folder build around ``executable`` at the stable path. Refused when
    anything does not check out; the stable path is then as it was."""
    expected = expected_sha256.lower()
    if not _SHA256.fullmatch(expected):
        raise Refused("--sha256 must be the executable's SHA-256 (64 hex digits)")
    if not _regular_file(executable) or _sha256(executable) != expected:
        raise Refused("the binary does not match the expected SHA-256; refusing to install")
    source = executable.parent
    if os.path.lexists(source / RECEIPT_NAME):
        raise Refused(f"the bundle already holds {RECEIPT_NAME}; refusing to install")
    _check_links_stay_inside(source)
    if layout.windows and junctions is None:
        junctions = WindowsJunctions()

    _real_directory(layout.prefix, "prefix")
    _real_directory(layout.versions, "versions")
    if not layout.windows:
        _real_directory(layout.switch.parent, "bin")
    current = _current_copy(layout, junctions)
    previous: str | None = None
    if current is not None:
        receipt = _receipt(current)
        recorded = receipt.get("version") if receipt else None
        previous = recorded if isinstance(recorded, str) else None
        running = current / layout.executable
        if previous is not None and _regular_file(running):
            if newer(previous, version):
                return Outcome("kept", layout.stable, version, previous, current)
            if (
                previous == version
                and receipt is not None
                and receipt.get("binary_sha256") == expected
                and _sha256(running) == expected
            ):
                return Outcome("unchanged", layout.stable, version, previous, current)

    layout.prefix.mkdir(parents=True, exist_ok=True)
    _real_directory(layout.prefix, "prefix")
    _mkdir(layout.versions, "versions")
    copy = _fresh_copy_dir(layout, version)
    try:
        shutil.copytree(source, copy, symlinks=True, dirs_exist_ok=True)
        _check_links_stay_inside(copy)
        _make_modes_safe(copy)
        copied = copy / layout.executable
        if not _regular_file(copied) or _sha256(copied) != expected:
            raise Refused("the copy does not match the expected SHA-256; refusing to install")
        reported = version_of(copied)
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
                "binary_sha256": expected,
                "attestation": {"state": "editor-package", "method": "sha256"},
                "source": "bundled",
                "stable_path": str(layout.stable),
                "installed_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        )
        _switch(layout, copy, junctions, current is not None)
    except BaseException:
        _remove_copy(layout, copy)
        raise
    _remove_older_copies(layout, version, copy)
    return Outcome("installed", layout.stable, version, previous, copy)


# --- the command ----------------------------------------------------------------------------


def _parse(args: Sequence[str]) -> tuple[str, Path | None, bool]:
    sha256: str | None = None
    prefix: Path | None = None
    as_json = False
    items = list(args)
    while items:
        item = items.pop(0)
        if item == "--json":
            as_json = True
        elif item == "--sha256" and items:
            sha256 = items.pop(0)
        elif item == "--prefix" and items:
            prefix = Path(items.pop(0))
            if not prefix.is_absolute():
                raise ValueError("--prefix")
        else:
            raise ValueError(item)
    if sha256 is None:
        raise ValueError("--sha256")
    return sha256, prefix, as_json


def main(args: Sequence[str]) -> int:
    try:
        sha256, prefix, as_json = _parse(args)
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
    from ._delivery import target

    windows = sys.platform == "win32"
    layout = Layout(prefix or default_prefix(os.environ, Path.home(), windows), windows)
    try:
        outcome = self_install(
            Path(os.path.abspath(sys.executable)),
            expected_sha256=sha256,
            version=__version__,
            target=target(),
            layout=layout,
        )
    except Refused as refused:
        sys.stderr.write(f"guardtrellis self-install: {refused}\n")
        return 1
    except OSError as error:
        sys.stderr.write(f"guardtrellis self-install: {error.strerror or 'I/O error'}\n")
        return 3
    if as_json:
        body = {
            "status": outcome.status,
            "stable_path": str(outcome.stable),
            "version": outcome.version,
            "previous_version": outcome.previous_version,
        }
        sys.stdout.write(json.dumps(body) + "\n")
    else:
        sys.stderr.write(f"guardtrellis self-install: {outcome.status} ({outcome.version})\n")
        sys.stdout.write(f"{outcome.stable}\n")
    return 0
