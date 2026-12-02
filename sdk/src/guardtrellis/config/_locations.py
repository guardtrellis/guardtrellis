"""Where config files live, worked out without trusting environment variables.

A project's host settings can set environment variables for hook processes (Claude Code's
``env`` setting, for one), so ``HOME``, ``XDG_CONFIG_HOME``, ``APPDATA`` and ``ProgramData``
could point GuardTrellis at a permissive config a repository ships. The user's home comes
from the account database on POSIX and the known-folder API on Windows instead; only when
those fail does it fall back to the environment. Tests choose locations through explicit
parameters of ``load_effective`` and ``fingerprint``, never through the environment.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

PROJECT_FILE = ".guardtrellis.toml"
CONFIG_FILE = "config.toml"
SALT_FILE = "fingerprint-salt"

# FOLDERID_ProgramData and FOLDERID_RoamingAppData.
_PROGRAM_DATA = "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97"
_ROAMING_APP_DATA = "3EB685DB-65F9-4CF6-A03A-E3EF65729F3D"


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


def _home() -> Path:
    """The account's home directory from the password database, not ``$HOME``."""
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except Exception:
        # No account entry (some containers): the environment is all there is.
        return Path(os.path.expanduser("~"))


def managed_config_file(system: str | None = None) -> Path:
    """The managed (enterprise) config file for this operating system."""
    system = system or sys.platform
    if system == "darwin":
        return Path("/Library/Application Support/GuardTrellis") / CONFIG_FILE
    if _windows(system):
        base = _known_folder(_PROGRAM_DATA) or r"C:\ProgramData"
        return Path(base) / "GuardTrellis" / CONFIG_FILE
    return Path("/etc/guardtrellis") / CONFIG_FILE


def user_config_dir(system: str | None = None) -> Path:
    """The per-user config directory: ``~/.config/guardtrellis`` or
    ``%APPDATA%\\GuardTrellis``. It holds ``config.toml`` and the fingerprint salt."""
    if _windows(system):
        roaming = _known_folder(_ROAMING_APP_DATA)
        if roaming is None:
            roaming = os.environ.get("APPDATA") or str(_home() / "AppData" / "Roaming")
        return Path(roaming) / "GuardTrellis"
    return _home() / ".config" / "guardtrellis"


def find_project_root(start: str | os.PathLike[str]) -> Path | None:
    """The nearest directory at or above ``start`` holding a ``.git`` entry (the repo root),
    or None. The search stops at the user's home and at the filesystem root, so a config
    left in a parent directory such as /tmp is never picked up."""
    try:
        here = Path(os.path.realpath(start))
    except (OSError, ValueError):
        return None
    if not here.is_dir():
        here = here.parent
    home = _home()
    for directory in (here, *here.parents):
        if (directory / ".git").exists():
            return directory
        if directory == home:
            return None
    return None
