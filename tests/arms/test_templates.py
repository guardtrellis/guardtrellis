"""Every hook entry an arm ships is what `guardtrellis install` writes (generated from the
SDK by gt_arms), and no template names a user's path."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import tomllib
from pathlib import Path

import gt_arms
import pytest
from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import _guard, _plugins
from guardtrellis.cli import install as ins

ROOT = gt_arms.ROOT
ARMS = gt_arms.ARMS
HOSTS = hc.HOSTS


@pytest.mark.parametrize("relative", sorted(gt_arms.templates()))
def test_every_template_is_byte_for_byte_what_the_sdk_generates(relative, templates):
    assert (ROOT / relative).read_bytes() == templates[relative].encode("utf-8"), (
        f"{relative} is stale: run `uv run --frozen --project sdk python tests/arms/gt_arms.py "
        "--write` and review the diff"
    )


def test_a_planted_edit_to_a_template_is_caught(tmp_path):
    copy = tmp_path / "repo"
    for relative in gt_arms.templates():
        target = copy / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    assert gt_arms.stale(copy) == []
    hooks = copy / "arms/claude-code/plugin/hooks/hooks.json"
    hooks.write_text(hooks.read_text().replace('"timeout": 30', '"timeout": 3', 1))
    (copy / "arms/cursor/templates/cursorignore").unlink()
    assert gt_arms.stale(copy) == [
        "arms/claude-code/plugin/hooks/hooks.json",
        "arms/cursor/templates/cursorignore",
    ]


def _install_commands(host: str, binary: str) -> set[str]:
    found = set()
    for entry in hc.entries(host, [binary], "linux").values():
        handlers = entry.get("hooks", [entry])
        for handler in handlers:
            found.update(str(handler[key]) for key in ("command", "bash") if key in handler)
    return found


def _hook_strings(value: object) -> list[str]:
    if isinstance(value, dict):
        return [s for key, item in value.items() for s in _hook_strings(item)] + [
            item
            for key, item in value.items()
            if key in ("command", "bash", "powershell") and isinstance(item, str)
        ]
    if isinstance(value, list):
        return [s for item in value for s in _hook_strings(item)]
    return []


def _config_files() -> list[Path]:
    files = []
    for path in sorted(ARMS.rglob("*")):
        if "node_modules" in path.parts or not path.is_file():
            continue
        if path.suffix in (".json", ".toml"):
            files.append(path)
    return files


def test_every_hook_command_in_any_arm_config_is_one_install_writes():
    """Not only the generated templates: any JSON or TOML file in an arm that runs
    GuardTrellis's hook must run exactly what install writes, for the stable path (as the
    shell expands it) or the managed system path, and be one of the generated templates."""
    allowed: set[str] = set()
    for host in HOSTS:
        allowed |= _install_commands(host, gt_arms.SYSTEM_BINARY)
        allowed |= {gt_arms.portable_command(c) for c in _install_commands(host, gt_arms.SENTINEL)}
    for event in json.loads(gt_arms.copilot_portable())["hooks"].values():
        allowed |= {event[0]["bash"], event[0]["powershell"]}
    seen = 0
    for path in _config_files():
        text = path.read_text(encoding="utf-8")
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
        commands = [c for c in _hook_strings(data) if hc.runs_guardtrellis(c.replace("& ", ""))]
        if not commands:
            continue
        relative = path.relative_to(ROOT).as_posix()
        assert relative in gt_arms.templates(), f"{relative} holds hooks but is not generated"
        for command in commands:
            seen += 1
            assert command in allowed, f"{relative}: a hook command install would not write"
            words = [word.strip("'") for word in command.split()]
            assert "--protocol" in words and words[words.index("--protocol") + 1] == "1"
            assert "--event" in words
    assert seen >= 30  # every template was looked at


def test_every_host_event_has_exactly_one_entry_in_each_template(templates):
    for relative, host in [
        ("arms/claude-code/plugin/hooks/hooks.json", "claude-code"),
        ("arms/claude-code/managed/managed-settings.json", "claude-code"),
        ("arms/copilot/templates/.github/hooks/guardtrellis.json", "copilot"),
        ("arms/cursor/plugin/hooks/hooks.json", "cursor"),
        ("arms/cursor/managed/hooks.json", "cursor"),
    ]:
        hooks = json.loads(templates[relative])["hooks"]
        assert list(hooks) == list(hc.EVENTS[host]), relative
        assert all(len(items) == 1 for items in hooks.values()), relative
    codex = tomllib.loads(templates["arms/codex/managed/requirements.toml"])
    assert list(codex["hooks"]) == list(hc.EVENTS["codex"])
    assert codex["features"] == {"hooks": True}


def test_plugin_hooks_fail_closed_where_the_host_lets_them(templates):
    claude = json.loads(templates["arms/claude-code/plugin/hooks/hooks.json"])["hooks"]
    for event, groups in claude.items():
        handler = groups[0]["hooks"][0]
        expected = "block" if event != "PostToolUseFailure" else "continue"  # warns only
        assert handler.get("onFailure") == expected, event
    cursor = json.loads(templates["arms/cursor/plugin/hooks/hooks.json"])["hooks"]
    assert all(items[0]["failClosed"] is True for items in cursor.values())


def test_the_cursorignore_template_is_the_block_install_writes(tmp_path):
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    loc = hc.Locations(tmp_path / "home", project, "linux")
    state = tmp_path / "state"
    ins.install("cursor", "project", loc=loc, state=state, binary=["/x/guardtrellis"],
                out=lambda _: None, check_other_routes=False)  # fmt: skip
    written = (project / ".cursorignore").read_text(encoding="utf-8")
    assert written == (ARMS / "cursor/templates/cursorignore").read_text(encoding="utf-8")


def test_plugin_templates_are_the_sdks_plugin_hooks(templates):
    """The plugins ship exactly what doctor checks a plugin against (cli/_plugins.py)."""
    for host in ("claude-code", "cursor"):
        shipped = json.loads(templates[f"arms/{host}/plugin/hooks/hooks.json"])
        assert shipped == _plugins.plugin_hooks(host)


def test_the_shared_copilot_file_is_what_install_portable_writes(tmp_path):
    """`guardtrellis install copilot --scope project --portable` run for real writes the
    shipped template byte for byte, and the plugins' commands use the same guarded prefix."""
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    loc = hc.Locations(tmp_path / "home", project, "linux")
    ins.install("copilot", "project", loc=loc, state=tmp_path / "state",
                binary=["/x/guardtrellis"], out=lambda _: None, check_other_routes=False,
                portable=True)  # fmt: skip
    written = (project / ".github/hooks/guardtrellis.json").read_bytes()
    template = ARMS / "copilot/templates/.github/hooks/guardtrellis.json"
    assert written == template.read_bytes()
    assert "/x/guardtrellis" not in written.decode("utf-8")
    shipped = json.loads(written)["hooks"]
    for event in hc.EVENTS["copilot"]:
        installed = hc.entries("copilot", [gt_arms.SENTINEL], "linux")[event]["bash"]
        assert gt_arms.portable_command(installed) == shipped[event][0]["bash"]
        assert hc.is_portable(shipped[event][0])
    for host in ("claude-code", "cursor"):
        for handler in _hook_strings(_plugins.plugin_hooks(host)):
            assert handler.startswith(hc.PORTABLE_BASH_PREFIX), host


# --- No user paths -------------------------------------------------------------------------

USER_PATH = re.compile(
    r"(/home/|/Users/|[A-Za-z]:\\\\?Users|%USERPROFILE%|\$USERPROFILE"
    r"|(?<![\w$])~/|/tmp/|/var/folders/)"
)
# Absolute paths a template may name, each for a stated reason.
ALLOWED_ABSOLUTE = {
    gt_arms.SYSTEM_BINARY: "managed config: the macOS package's path (or install.sh --prefix)",
    "/root/.local/share/guardtrellis/bin/guardtrellis": (
        "copilot-setup-steps.yml: the cloud agent's documented HOME is /root"
    ),
}
TEMPLATE_SUFFIXES = {".json", ".toml", ".yml", ".yaml"}


def _templates_and_configs() -> list[Path]:
    paths = [p for p in gt_arms.arm_files() if p.suffix in TEMPLATE_SUFFIXES]
    return sorted([*paths, ARMS / "cursor/templates/cursorignore"])


def user_paths(text: str) -> list[str]:
    """User- or machine-specific paths in a template's text (allowed ones removed)."""
    for allowed in ALLOWED_ABSOLUTE:
        text = text.replace(allowed, "")
    return USER_PATH.findall(text)


@pytest.mark.parametrize(
    "path", _templates_and_configs(), ids=lambda p: p.relative_to(ARMS).as_posix()
)
def test_no_template_names_a_user_path(path):
    assert user_paths(path.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    "planted",
    [
        '"command": "/home/alice/.local/share/guardtrellis/bin/guardtrellis hook cursor"',
        'bash = "/Users/bob/bin/guardtrellis hook codex"',
        r'"powershell": "& C:\\Users\\eve\\guardtrellis.exe"',
        'command = "~/bin/guardtrellis hook codex"',
        "run: /tmp/x/guardtrellis version",
    ],
)
def test_a_planted_user_path_is_caught(planted):
    assert user_paths(planted)


def test_templates_call_the_binary_only_by_the_stable_or_system_path(templates):
    powershell = hc.PORTABLE_POWERSHELL_GUARDED + f'g "{gt_arms.PORTABLE_POWERSHELL_BINARY}" '
    for relative, text in templates.items():
        if relative.endswith("cursorignore"):
            continue
        data = tomllib.loads(text) if relative.endswith(".toml") else json.loads(text)
        for command in _hook_strings(data):
            plain = _guard.unguarded(command)
            if relative.startswith("arms/copilot/"):
                assert plain != command, "a Copilot command without its guard"
                assert plain.startswith((hc.PORTABLE_BASH_GUARDED, powershell))
                continue
            if command.startswith(gt_arms.PORTABLE_BASH_PREFIX):
                continue
            assert shlex.split(command)[0] == gt_arms.SYSTEM_BINARY, relative


def test_the_portable_commands_refuse_a_relative_install_location(tmp_path):
    """WS2.5's guard: with a relative XDG_DATA_HOME (or HOME), a plugin's command exits 2
    instead of running a binary planted in the repository."""
    planted = tmp_path / "rel" / "guardtrellis" / "bin" / "guardtrellis"
    planted.parent.mkdir(parents=True)
    planted.write_text("#!/bin/sh\necho planted\n")
    planted.chmod(0o755)
    command = json.loads((ROOT / "arms/claude-code/plugin/hooks/hooks.json").read_text())["hooks"][
        "PreToolUse"
    ][0]["hooks"][0]["command"]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "XDG_DATA_HOME": "rel"}
    result = subprocess.run(
        ["sh", "-c", command], env=env, cwd=tmp_path, capture_output=True, text=True,
        input="{}", timeout=30, check=False,
    )  # fmt: skip
    assert result.returncode == 2 and "planted" not in result.stdout
