"""The sandbox and the isolation guard, each shown to catch a planted violation."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from harness.sandbox import IsolationGuard, make_sandbox, real_homes


def _fake_guard(tmp_path: Path) -> tuple[IsolationGuard, Path, Path]:
    home = tmp_path / "pretend-real-home"
    system = tmp_path / "pretend-etc-guardtrellis"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"hooks": {}}\n')
    return IsolationGuard(homes=[home], system=[str(system)], repo=None), home, system


def test_guard_catches_a_changed_host_config(tmp_path: Path) -> None:
    guard, home, _ = _fake_guard(tmp_path)
    before = guard.snapshot()
    (home / ".claude" / "settings.json").write_text('{"hooks": {"PreToolUse": []}}\n')
    after = guard.snapshot()
    assert guard.changes(before, after) == [f"changed {home / '.claude' / 'settings.json'}"]
    saved = guard.save_originals(before, after, tmp_path / "originals")
    assert saved and b'{"hooks": {}}' in next((tmp_path / "originals").iterdir()).read_bytes()


def test_guard_catches_created_files_and_directories(tmp_path: Path) -> None:
    guard, home, system = _fake_guard(tmp_path)
    before = guard.snapshot()
    (home / ".config" / "guardtrellis").mkdir(parents=True)
    (home / ".config" / "guardtrellis" / "fingerprint-salt").write_text("x")
    system.mkdir()
    after = guard.snapshot()
    changes = guard.changes(before, after)
    assert f"created {home / '.config' / 'guardtrellis' / 'fingerprint-salt'}" in changes
    assert f"created {system}" in changes


def test_guard_sees_a_planted_symlink_without_following_it(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("symlinks need privileges on Windows")
    guard, home, _ = _fake_guard(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("not watched")
    before = guard.snapshot()
    (home / ".codex").mkdir()
    (home / ".codex" / "hooks.json").symlink_to(outside)
    after = guard.snapshot()
    assert f"created {home / '.codex' / 'hooks.json'}" in guard.changes(before, after)
    assert outside.read_text() == "not watched"


def test_guard_catches_a_dirty_repository(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    guard = IsolationGuard(homes=[], system=[], repo=repo)
    before = guard.snapshot()
    (repo / "stray.txt").write_text("written by a test")
    assert guard.changes(before, guard.snapshot()) == ["the repository checkout changed (git status differs)"]


def test_sandbox_environment_never_names_the_real_home(tmp_path: Path) -> None:
    box = make_sandbox(tmp_path)
    env = box.env()
    homes = {str(h) for h in real_homes()}
    for key, value in env.items():
        if key in ("PATH",):
            continue
        assert value not in homes, key
        assert not any(value.startswith(h + os.sep) for h in homes if h != "/") or str(tmp_path) in value, key
    for key in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR"):
        assert Path(env[key]).is_relative_to(box.root), key
    assert (box.project / ".git").exists()


def test_sandbox_plant_refuses_paths_outside_it(tmp_path: Path) -> None:
    box = make_sandbox(tmp_path)
    with pytest.raises(ValueError):
        box.plant("../../escape.txt", "x")
    assert box.plant("sub/ok.txt", "x").read_text() == "x"


def test_written_files_are_tracked(tmp_path: Path) -> None:
    box = make_sandbox(tmp_path)
    before = box.files()
    (box.xdg("state") / "guardtrellis").mkdir()
    (box.xdg("state") / "guardtrellis" / "audit.jsonl").write_text("{}\n")
    # New directories count as written too: their names are searched (e2e review 4, S4).
    state = box.xdg("state") / "guardtrellis"
    assert box.written(before) == [state, state / "audit.jsonl"]


def test_importing_the_sdk_fails_inside_the_suite() -> None:
    with pytest.raises(ImportError, match="black-box"):
        __import__("guardtrellis")
    assert "guardtrellis" not in sys.modules


def test_safe_install_refuses_a_dry_run_that_names_the_real_home(tmp_path: Path) -> None:
    from harness import lifecycle
    from harness.binary import Binary

    box = make_sandbox(tmp_path)
    home = real_homes()[0]
    script = tmp_path / "fake-gt"
    script.write_text(f"#!/bin/sh\necho 'would write {home}/.claude/settings.json'\n")
    script.chmod(0o755)
    if sys.platform == "win32":
        pytest.skip("POSIX shell script")
    with pytest.raises(lifecycle.UnsafeInstall):
        lifecycle.safe_install(Binary([str(script)], "fake"), box, "install", "claude-code", "--scope", "user")


@pytest.mark.parametrize(
    ("platform", "relative"),
    [
        ("darwin", "Library/Logs/GuardTrellis"),
        ("win32", "AppData/Local/GuardTrellis/logs"),
        ("linux", ".local/state/guardtrellis"),
    ],
)
def test_guardtrellis_state_appearing_in_a_real_home_is_caught(tmp_path, monkeypatch, platform, relative) -> None:
    """The session check detects changes in each OS's log directory under a pretend home."""
    import conftest

    box = make_sandbox(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", platform)
        expected = box.xdg("state") / "guardtrellis" if platform == "linux" else box.home / relative
        assert box.audit_dir == expected
    monkeypatch.setattr(conftest, "real_homes", lambda: [tmp_path])
    before = conftest._real_state()  # noqa: SLF001
    state = tmp_path / relative
    state.mkdir(parents=True)
    assert conftest._real_state() != before  # noqa: SLF001
    (state / "audit.jsonl").write_text("{}\n")
    appeared = conftest._real_state()  # noqa: SLF001
    (state / "audit.jsonl").write_text("{}\n{}\n")
    assert conftest._real_state() != appeared, "a change to an existing file counts too"  # noqa: SLF001
