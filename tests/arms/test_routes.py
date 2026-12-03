"""Each arm's install route, end to end through the `guardtrellis` command: setup adds only
GuardTrellis's entries, remove leaves every file byte for byte as it was, and a plugin and
`guardtrellis install` are never both active (one route per host)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import gt_arms
import pytest
from guardtrellis.cli import _hostconfig as hc

ARMS = gt_arms.ARMS

# Unrelated config a user already has, in each file install edits. Odd formatting on purpose:
# uninstall must give these exact bytes back.
CLAUDE = """{
    "model": "opus",
  "permissions": {"allow": ["Bash(git status)"]},
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/lint/check.sh"}]}
    ],
    "Stop": []
  },
  "env": {"EDITOR": "vim"}
}
"""
CODEX = (
    '{"hooks": {"Stop": [{"hooks": '
    '[{"type": "command", "command": "notify-send done", "timeout": 5}]}]}}\n'
)
CURSOR = """{
  "version": 1,
  "hooks": {
    "afterFileEdit": [ { "command": "./hooks/format.sh" } ]
  }
}
"""
CURSORIGNORE = "dist/\n# keep\nnode_modules"  # no final newline on purpose
COPILOT_OTHER = (
    '{"version": 1, "hooks": {"sessionStart": [{"type": "command", "bash": "echo hi"}]}}\n'
)


def _files(host: str, scope: str, home: Path, project: Path) -> dict[Path, str]:
    """The unrelated files to plant for one route: path -> content."""
    if host == "claude-code":
        base = home if scope == "user" else project
        return {base / ".claude" / "settings.json": CLAUDE}
    if host == "codex":
        base = home if scope == "user" else project
        return {base / ".codex" / "hooks.json": CODEX}
    if host == "cursor":
        base = home if scope == "user" else project
        files = {base / ".cursor" / "hooks.json": CURSOR}
        if scope == "project":
            files[project / ".cursorignore"] = CURSORIGNORE
        return files
    hooks = home / ".copilot" / "hooks" if scope == "user" else project / ".github" / "hooks"
    return {hooks / "team.json": COPILOT_OTHER}


def gt(args: list[str], isolate: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        **isolate,
    }
    return subprocess.run(
        [sys.executable, "-m", "guardtrellis", *args],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )


def _without_ours(value: object, host: str) -> object:
    """``value`` (a parsed config) with GuardTrellis's entries and the containers install
    created for them dropped, for comparison with the file before install."""
    if not isinstance(value, dict) or not isinstance(value.get("hooks"), dict):
        return value
    hooks = {}
    for event, items in value["hooks"].items():
        kept = [
            item
            for item in items
            if not any(
                hc.is_ours(h, host)
                for h in (item.get("hooks", [item]) if isinstance(item, dict) else [])
            )
        ]
        if kept or event in ("Stop",):
            hooks[event] = kept
    return {**value, "hooks": hooks}


@pytest.mark.parametrize("scope", ["user", "project"])
@pytest.mark.parametrize("host", hc.HOSTS)
def test_setup_adds_only_our_entries_and_remove_restores_every_byte(host, scope, isolate, tmp_path):
    home = Path(isolate["HOME"])
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    planted = _files(host, scope, home, project)
    for path, content in planted.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    result = gt(["install", host, "--scope", scope], isolate, project)
    assert result.returncode == 0, result.stderr
    for path, content in planted.items():
        after = path.read_text(encoding="utf-8")
        if path.name == ".cursorignore":
            assert (
                after.startswith(content)
                and gt_arms.templates()["arms/cursor/templates/cursorignore"] in after
            )
        elif host == "copilot":
            assert after == content  # Copilot gets a file of its own
        else:
            assert after != content
            assert _without_ours(json.loads(after), host) == json.loads(content)
    if host == "copilot":
        written = planted and next(iter(planted)).parent / "guardtrellis.json"
        assert written and json.loads(written.read_text())["hooks"]

    result = gt(["uninstall", host, "--scope", scope], isolate, project)
    assert result.returncode == 0, result.stderr
    for path, content in planted.items():
        assert path.read_bytes() == content.encode("utf-8"), path
    if host == "copilot":
        assert not (next(iter(planted)).parent / "guardtrellis.json").exists()


@pytest.mark.parametrize("host", ["claude-code", "cursor"])
def test_a_plugin_and_install_are_never_both_active(host, isolate, tmp_path):
    """With the arm's plugin installed the way the host installs it, `guardtrellis install`
    refuses and doctor names the plugin as the route; with installed hooks first, enabling
    the plugin makes doctor warn about two routes."""
    home = Path(isolate["HOME"])
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    binary = Path(isolate["XDG_DATA_HOME"]) / "guardtrellis" / "bin" / "guardtrellis"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    if host == "claude-code":
        settings = home / ".claude" / "settings.json"
        cache = home / ".claude" / "plugins" / "cache" / "guardtrellis" / "guardtrellis" / gt_arms.VERSION
        record = {"scope": "user", "installPath": str(cache), "version": gt_arms.VERSION}
        installed = {"version": 2, "plugins": {"guardtrellis@guardtrellis": [record]}}

        def enable() -> None:
            # As `claude plugin install guardtrellis@guardtrellis` leaves it.
            shutil.copytree(ARMS / "claude-code" / "plugin", cache)
            (cache.parents[3] / "installed_plugins.json").write_text(json.dumps(installed))
            data = json.loads(settings.read_text()) if settings.exists() else {}
            data["enabledPlugins"] = {"guardtrellis@guardtrellis": True}
            settings.write_text(json.dumps(data))

        def disable() -> None:
            # As `claude plugin disable guardtrellis@guardtrellis` leaves it.
            data = json.loads(settings.read_text())
            data["enabledPlugins"] = {"guardtrellis@guardtrellis": False}
            settings.write_text(json.dumps(data))

        def reenable() -> None:
            data = json.loads(settings.read_text())
            data["enabledPlugins"] = {"guardtrellis@guardtrellis": True}
            settings.write_text(json.dumps(data))
    else:
        local = home / ".cursor" / "plugins" / "local" / "guardtrellis-cursor"

        def enable() -> None:
            shutil.copytree(ARMS / "cursor" / "plugin", local)

        def disable() -> None:
            shutil.rmtree(local)

        reenable = enable

    enable()
    refused = gt(["install", host], isolate, project)
    assert refused.returncode == 1 and "plugin" in refused.stderr
    doctor = gt(["doctor", "--host", host], isolate, project)
    assert f"ok    {host} hooks: provided by the GuardTrellis plugin" in doctor.stdout

    disable()
    doctor = gt(["doctor", "--host", host], isolate, project)
    assert doctor.returncode == 1  # a disabled or removed plugin is no route
    assert gt(["install", host], isolate, project).returncode == 0
    reenable()
    doctor = gt(["doctor", "--host", host], isolate, project)
    assert doctor.returncode == 1
    assert f"warn  {host} hooks: two routes run GuardTrellis's hooks" in doctor.stdout
    assert f"guardtrellis uninstall {host} --scope user" in doctor.stdout
