"""Fixtures for the arms' tests (WS2.1-2.4).

Every test runs with HOME, the XDG directories and TMPDIR pointed into its own tmp_path, so
neither the tests nor any `guardtrellis` or host CLI they start can write a real home. A
session guard records, before and after the session, what GuardTrellis could plausibly touch
in the account's real home and in system config locations (GuardTrellis's state and data
directories, each host's hook files, the managed locations), and fails the session if any
of it changed.

Tools a plain run may lack (PyYAML, jsonschema, the pinned actionlint, the Claude Code CLI)
make their tests skip locally and fail when GT_REQUIRE_SPEC (CI) is set, except the Claude
Code CLI, which only GT_REQUIRE_HOST_CLIS requires.
"""

from __future__ import annotations

import hashlib
import os
import pwd
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import gt_arms  # noqa: E402

# E2E suite drivers, kept here until feat/e2e-suite meets this branch; they need its harness.
collect_ignore = ["e2e_drivers"]

REQUIRED = bool(os.environ.get("GT_REQUIRE_SPEC"))
REAL_HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
# Read before any test points HOME elsewhere.
TOOLS_DIR = Path(
    os.environ.get("GT_TOOLS_DIR") or Path.home() / ".cache" / "guardtrellis-tools"
).absolute()
_WATCHED = [
    REAL_HOME / ".local" / "state" / "guardtrellis",
    REAL_HOME / ".local" / "share" / "guardtrellis",
    REAL_HOME / ".config" / "guardtrellis",
    REAL_HOME / ".claude" / "settings.json",
    REAL_HOME / ".codex" / "hooks.json",
    REAL_HOME / ".copilot" / "hooks",
    REAL_HOME / ".cursor" / "hooks.json",
    REAL_HOME / ".cursor" / "plugins",
    Path("/etc/claude-code"),
    Path("/etc/codex"),
    Path("/etc/cursor"),
    Path("/etc/github-copilot"),
    Path("/etc/guardtrellis"),
    Path("/usr/local/guardtrellis"),
]


def skip_or_fail(reason: str) -> None:
    if REQUIRED:
        pytest.fail(f"{reason} (GT_REQUIRE_SPEC is set, so this cannot be skipped)")
    pytest.skip(reason)


def _state(path: Path) -> object:
    """What matters about one watched path: whether it exists and, for files, whether it
    mentions GuardTrellis's hook (a host's own settings files change for other reasons)."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "missing"
    except OSError as error:
        return ("unreadable", error.errno)
    if path.is_symlink() or not path.is_dir():
        if path.name == "settings.json":
            try:
                text = path.read_bytes()
            except OSError:
                return "unreadable"
            return ("settings", text.count(b"guardtrellis"))
        return ("file", info.st_size, info.st_mtime_ns)
    entries = []
    for directory, dirs, files in os.walk(path):
        for name in sorted([*dirs, *files]):
            item = Path(directory) / name
            stat = item.lstat()
            entries.append((str(item), stat.st_size, stat.st_mtime_ns))
    return ("dir", hashlib.sha256(repr(entries).encode()).hexdigest())


@pytest.fixture(scope="session", autouse=True)
def nothing_outside() -> Iterator[None]:
    before = {path: _state(path) for path in _WATCHED}
    yield
    changed = [str(path) for path in _WATCHED if _state(path) != before[path]]
    assert not changed, f"the arms' tests changed paths outside their temp dirs: {changed}"


@pytest.fixture(autouse=True)
def isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    home = tmp_path / "home"
    home.mkdir()
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "TMPDIR": str(tmp_path),
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    for name in ("CODEX_HOME", "COPILOT_HOME", "GUARDTRELLIS_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    return env


@pytest.fixture(scope="session")
def templates() -> dict[str, str]:
    return gt_arms.templates()
