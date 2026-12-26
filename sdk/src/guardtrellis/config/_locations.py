"""Where config files live, worked out without trusting environment variables, and whether
the managed one can be trusted.

A project's host settings can set environment variables for hook processes (Claude Code's
``env`` setting, for one), so ``HOME``, ``XDG_CONFIG_HOME``, ``APPDATA`` and ``ProgramData``
could point GuardTrellis at a permissive config a repository ships. The user's home comes
from the account database on POSIX and the known-folder API on Windows instead. When those
fail there is no user config at all: the environment is never followed. Tests choose
locations through explicit parameters of ``load_effective`` and ``fingerprint``.

A managed config may loosen protection (choose a weaker policy, lock it, add excludes), so
it is trusted only when nobody but an administrator could have written it: the file and
every directory above it owned by root (SYSTEM, Administrators or TrustedInstaller on
Windows) and writable by no one else. Otherwise it can only tighten.
"""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Callable, Iterable
from pathlib import Path, PurePath

PROJECT_FILE = ".guardtrellis.toml"
CONFIG_FILE = "config.toml"
SALT_FILE = "fingerprint-salt"

# FOLDERID_ProgramData, FOLDERID_RoamingAppData and FOLDERID_Profile.
_PROGRAM_DATA = "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97"
_ROAMING_APP_DATA = "3EB685DB-65F9-4CF6-A03A-E3EF65729F3D"
_PROFILE = "5E6C858F-0E22-4760-9AFE-EA3317B67173"


def _windows(system: str | None) -> bool:
    return (system or sys.platform).startswith(("win", "cygwin"))


def _known_folder(folder: str) -> str | None:
    """A Windows known folder from the shell API (the registry), or None."""
    try:
        import ctypes
        import uuid

        guid = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID(folder).bytes_le)
        result = ctypes.c_wchar_p()
        windll = getattr(ctypes, "windll")  # noqa: B009 (absent from typeshed off Windows)
        status = windll.shell32.SHGetKnownFolderPath(
            ctypes.byref(guid), 0, None, ctypes.byref(result)
        )
        try:
            return str(result.value) if status == 0 and result.value else None
        finally:
            windll.ole32.CoTaskMemFree(result)
    except Exception:
        return None


def _home(system: str | None = None) -> Path | None:
    """The account's home directory from the password database (the known-folder API on
    Windows), or None when the account has no entry. Never ``$HOME``."""
    if _windows(system):
        profile = _known_folder(_PROFILE)
        return Path(profile) if profile else None
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir)  # type: ignore[attr-defined,unused-ignore]
    except Exception:
        return None


def managed_config_file(system: str | None = None) -> Path:
    """The managed (enterprise) config file for this operating system."""
    system = system or sys.platform
    if system == "darwin":
        return Path("/Library/Application Support/GuardTrellis") / CONFIG_FILE
    if _windows(system):
        base = _known_folder(_PROGRAM_DATA) or r"C:\ProgramData"
        return Path(base) / "GuardTrellis" / CONFIG_FILE
    return Path("/etc/guardtrellis") / CONFIG_FILE


def user_config_dir(system: str | None = None) -> Path | None:
    """The per-user config directory, ``~/.config/guardtrellis`` or
    ``%APPDATA%\\GuardTrellis``, holding ``config.toml`` and the fingerprint salt; None when
    the account database or known-folder API cannot say where it is."""
    if _windows(system):
        roaming = _known_folder(_ROAMING_APP_DATA)
        return Path(roaming) / "GuardTrellis" if roaming else None
    home = _home(system)
    return home / ".config" / "guardtrellis" if home is not None else None


def find_project_root(start: str | os.PathLike[str]) -> Path | None:
    """The nearest directory at or above ``start`` holding a ``.git`` entry or a
    ``.guardtrellis.toml`` owned by the current user (the repo root), or None.

    The search never goes above the user's home, never crosses into another filesystem and
    never enters a directory anyone can write to (such as /tmp), so a marker someone else
    planted in a shared parent is never picked up; a marker owned by another user ends the
    search with no project. Anything it cannot check also means no project.
    """
    try:
        here = Path(os.path.realpath(start))
        if not here.is_dir():
            here = here.parent
        device = os.stat(here).st_dev
    except (OSError, ValueError):
        return None
    home = _home()
    posix = os.name == "posix"
    for directory in (here, *here.parents):
        try:
            info = os.stat(directory)
            if info.st_dev != device:
                return None
            if posix and info.st_mode & stat.S_IWOTH:
                return None
            for marker in (".git", PROJECT_FILE):
                try:
                    found = os.lstat(directory / marker)
                except FileNotFoundError:
                    continue
                if posix and found.st_uid != os.getuid():  # type: ignore[attr-defined,unused-ignore]
                    return None
                return directory
        except OSError:
            return None
        if home is not None and directory == home:
            return None
    return None


# --- Trusting the managed config ------------------------------------------------------------

# SYSTEM, Administrators and TrustedInstaller.
_TRUSTED_SIDS = frozenset(
    {
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    }
)
# Rights that let a principal change or replace the file itself: write and append data,
# delete, change permissions or owner, and the generic write and all rights.
_FILE_WRITE_RIGHTS = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
# Rights on a directory above it that let a principal replace what it holds: delete a
# child, delete or rename the directory, change permissions or owner, generic all. Adding
# new entries (which ProgramData allows every user) is not one of them.
_DIRECTORY_REPLACE_RIGHTS = 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000


def _posix_problem(path: Path, lstat: Callable[[Path], os.stat_result] = os.lstat) -> str | None:
    """Why ``path`` could have been written by someone other than root, or None. Checks
    every entry on the path as written and as resolved: owner root, and no group (unless the
    group is root's) or other write bit. Symbolic links are checked for owner only."""
    lexical = Path(os.path.abspath(path))
    resolved = Path(os.path.realpath(path))
    seen: set[PurePath] = set()
    for entry in (*_chain(lexical), *_chain(resolved)):
        if entry in seen:
            continue
        seen.add(entry)
        try:
            info = lstat(Path(entry))
        except OSError as error:
            return f"{entry} cannot be checked ({error.strerror})"
        if info.st_uid != 0:
            return f"{entry} is not owned by root"
        if stat.S_ISLNK(info.st_mode):
            continue
        if info.st_mode & stat.S_IWOTH or (info.st_mode & stat.S_IWGRP and info.st_gid != 0):
            return f"{entry} can be written by users other than root"
    return None


def _chain(path: PurePath) -> Iterable[PurePath]:
    return (path, *path.parents)


def _windows_security(path: PurePath) -> tuple[str, list[tuple[str, int]]]:
    """The owner SID of ``path`` and the (SID, access mask) of each access-allowed entry
    of its DACL that applies to it. A missing DACL (everyone allowed) is reported as the
    Everyone SID with every right. OSError when Windows cannot say."""
    import ctypes
    from ctypes import wintypes

    windll: object = getattr(ctypes, "windll")  # noqa: B009 (absent from typeshed off Windows)
    advapi32 = getattr(windll, "advapi32")  # noqa: B009
    kernel32 = getattr(windll, "kernel32")  # noqa: B009
    owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    status = advapi32.GetNamedSecurityInfoW(
        wintypes.LPCWSTR(str(path)),
        1,
        0x1 | 0x4,
        ctypes.byref(owner),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if status != 0:
        raise OSError(status, "the security descriptor cannot be read")
    try:

        def sid_string(sid: int | None) -> str:
            text = wintypes.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid), ctypes.byref(text)):
                raise OSError(0, "a SID cannot be read")
            try:
                return str(text.value)
            finally:
                kernel32.LocalFree(text)

        writers: list[tuple[str, int]] = []
        if not dacl.value:
            writers.append(("S-1-1-0", 0xFFFFFFFF))
        else:

            class _SizeInformation(ctypes.Structure):
                _fields_ = [
                    ("AceCount", wintypes.DWORD),
                    ("AclBytesInUse", wintypes.DWORD),
                    ("AclBytesFree", wintypes.DWORD),
                ]

            size = _SizeInformation()
            if not advapi32.GetAclInformation(dacl, ctypes.byref(size), ctypes.sizeof(size), 2):
                raise OSError(0, "the DACL cannot be read")
            for index in range(size.AceCount):
                ace = ctypes.c_void_p()
                if not advapi32.GetAce(dacl, index, ctypes.byref(ace)) or not ace.value:
                    raise OSError(0, "an access entry cannot be read")
                header = ctypes.cast(ace, ctypes.POINTER(ctypes.c_ubyte * 4)).contents
                ace_type, flags = header[0], header[1]
                if ace_type != 0 or flags & 0x08:  # not ACCESS_ALLOWED, or INHERIT_ONLY
                    continue
                mask = ctypes.cast(ace.value + 4, ctypes.POINTER(wintypes.DWORD)).contents.value
                writers.append((sid_string(ace.value + 8), int(mask)))
        return sid_string(owner.value), writers
    finally:
        kernel32.LocalFree(descriptor)


def _windows_problem(
    path: PurePath,
    describe: Callable[[PurePath], tuple[str, list[tuple[str, int]]]] = _windows_security,
) -> str | None:
    """Why ``path`` could have been written by a non-administrator, or None: every entry
    from the file up must be owned by SYSTEM, Administrators or TrustedInstaller; nobody
    else may write the file or replace anything above it."""
    for depth, entry in enumerate(_chain(path)):
        try:
            owner, allowed = describe(entry)
        except Exception:
            return f"{entry} cannot be checked"
        if owner not in _TRUSTED_SIDS:
            return f"{entry} is not owned by SYSTEM, Administrators or TrustedInstaller"
        rights = _FILE_WRITE_RIGHTS if depth == 0 else _DIRECTORY_REPLACE_RIGHTS
        if any(sid not in _TRUSTED_SIDS and mask & rights for sid, mask in allowed):
            return f"{entry} can be changed by users other than administrators"
    return None


def managed_problem(path: PurePath, system: str | None = None) -> str | None:
    """Why the managed config at ``path`` cannot be trusted to loosen anything, or None
    when only an administrator could have written it."""
    if _windows(system):
        return _windows_problem(path)
    return _posix_problem(Path(path))
