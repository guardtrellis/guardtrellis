"""Fixtures for the hook, install and CLI tests (WS1.3).

Every test here writes only under ``tmp_path``: HOME, the XDG directories, APPDATA,
LOCALAPPDATA and the project directory all point there. A session-level guard snapshots
the real locations GuardTrellis or an agent host could write (the account's home host
directories, system config directories, the interpreter and the checkout's own host config)
before the first test and fails the run if any of them changed.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from hookutil import REPO, Streams, hook_args, host_free_path


def _real_home() -> Path:
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError, AttributeError):
        return Path(os.path.expanduser("~"))


def _watched() -> list[Path]:
    home = _real_home()
    # The files and directories GuardTrellis's install, hooks and audit could write. The
    # rest of ~/.claude holds the running agents' own state, which changes by itself.
    names = [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".cursor/hooks.json",
        ".copilot/hooks",
        ".config/guardtrellis",
        ".local/state/guardtrellis",
        ".local/share/guardtrellis",
    ]
    paths = [home / name for name in names]
    paths += [
        Path("/etc/claude-code"),
        Path("/etc/codex"),
        Path("/etc/cursor"),
        Path("/etc/guardtrellis"),
        Path("/usr/local/bin"),
        Path(sys.executable).parent,
        Path(os.path.realpath(sys.executable)),
    ]
    for name in (".claude", ".codex", ".cursor", ".github/hooks", ".cursorignore"):
        paths.append(REPO / name)
        paths.append(REPO / "sdk" / name)
        # git writes a crafted index entry "/.claude/settings.json" at the filesystem root
        # (int-fix 1 review 2): nothing a test runs may do that.
        paths.append(Path("/") / name)
    paths.append(REPO / ".guardtrellis.toml")
    return paths


def _snapshot(paths: list[Path], limit: int = 20_000) -> dict[str, tuple[Any, ...]]:
    """(type, size, mtime, mode, link target) for each path and what is under it."""
    seen: dict[str, tuple[Any, ...]] = {}

    def note(path: Path) -> None:
        try:
            info = os.lstat(path)
        except OSError:
            seen[str(path)] = ("missing",)
            return
        target = os.readlink(path) if os.path.islink(path) else None
        seen[str(path)] = (info.st_mode, info.st_size, info.st_mtime_ns, target)

    for root in paths:
        note(root)
        if root.is_dir() and not root.is_symlink():
            for directory, dirs, files in os.walk(root):
                for name in [*dirs, *files]:
                    note(Path(directory) / name)
                    if len(seen) > limit:
                        return seen
    return seen


@pytest.fixture(scope="session", autouse=True)
def nothing_outside_the_temp_roots_changes() -> Iterator[None]:
    paths = _watched()
    before = _snapshot(paths)
    yield
    after = _snapshot(paths)
    changed = sorted(
        key for key in before.keys() | after.keys() if before.get(key) != after.get(key)
    )
    assert not changed, f"tests changed files outside their temp roots: {changed[:10]}"


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    """An environment whose every per-user location is under ``tmp_path``, and whose PATH
    finds no real agent host CLI (``host_free_path``)."""
    home = tmp_path / "home"
    home.mkdir()
    values = dict(os.environ)
    values["PATH"] = host_free_path(tmp_path / "no-host-clis", os.environ.get("PATH", ""))
    values.update(
        HOME=str(home),
        USERPROFILE=str(home),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_STATE_HOME=str(home / ".local" / "state"),
        XDG_DATA_HOME=str(home / ".local" / "share"),
        XDG_CACHE_HOME=str(home / ".cache"),
        APPDATA=str(home / "AppData" / "Roaming"),
        LOCALAPPDATA=str(home / "AppData" / "Local"),
        # Where Codex and Copilot read user hooks: their defaults under this home, whatever
        # the environment running the tests sets (int-fix 5: doctor warns when they point
        # elsewhere).
        CODEX_HOME=str(home / ".codex"),
        COPILOT_HOME=str(home / ".copilot"),
    )
    values.pop("PYTHONPATH", None)
    return values


@pytest.fixture
def isolate(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> dict[str, str]:
    """The same environment for in-process tests."""
    for key in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        monkeypatch.setenv(key, env[key])
    monkeypatch.setenv("APPDATA", env["APPDATA"])
    monkeypatch.setenv("LOCALAPPDATA", env["LOCALAPPDATA"])
    monkeypatch.setenv("CODEX_HOME", env["CODEX_HOME"])
    monkeypatch.setenv("COPILOT_HOME", env["COPILOT_HOME"])
    monkeypatch.setenv("PATH", env["PATH"])
    return env


@pytest.fixture
def run_hook(
    env: dict[str, str], tmp_path: Path
) -> Callable[..., subprocess.CompletedProcess[bytes]]:
    """Run ``guardtrellis hook`` in a child process with the temp environment."""

    def run(
        host: str,
        payload: Any,
        *extra: str,
        event: str | None = None,
        timeout: float = 60,
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[bytes]:
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return subprocess.run(
            [sys.executable, "-m", "guardtrellis", *hook_args(host, event, *extra)],
            input=data,
            capture_output=True,
            timeout=timeout,
            env=env,
            cwd=tmp_path,
            **kwargs,
        )

    return run


@pytest.fixture
def inprocess(
    monkeypatch: pytest.MonkeyPatch, isolate: dict[str, str]
) -> Callable[..., tuple[int, Streams]]:
    """Run ``guardtrellis hook`` in this process, with stdio replaced."""
    from guardtrellis import cli

    def run(host: str, payload: Any, *extra: str, event: str | None = None) -> tuple[int, Streams]:
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        streams = Streams(data)
        for name in ("stdin", "stdout", "stderr"):
            wrapper = io.TextIOWrapper(getattr(streams, name), encoding="utf-8", write_through=True)
            monkeypatch.setattr(sys, name, wrapper)
        status = cli.main(hook_args(host, event, *extra))
        return status, streams

    return run
