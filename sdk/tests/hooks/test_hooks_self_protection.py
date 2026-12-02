"""Self-protection: an agent's attempt to edit, move, delete, link over or redirect into
GuardTrellis's hook config, its config or its binary is denied, on every host, including
the obvious evasions (sed -i, redirection, rm, mv, cp, symlinks, relative paths, quoting)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis.hooks import _selfprotect


@pytest.fixture
def project(tmp_path: Path, isolate: dict[str, str]) -> Path:
    root = tmp_path / "project"
    for relative in (
        ".claude/settings.json",
        ".claude/commands/review.md",
        ".cursor/hooks.json",
        ".github/hooks/guardtrellis.json",
        ".github/workflows/ci.yml",
        "src/app.py",
        "src/hooks/useThing.ts",
        "notes/settings.json",
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
    home = Path(isolate["HOME"])
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    (home / ".claude" / "settings.json").write_text("{}\n")
    return root


def inspect(tool: str, arguments: Any, cwd: Path, extra: tuple[str, ...] = ()) -> str | None:
    return _selfprotect.inspect(tool, arguments, cwd=str(cwd), extra=extra)


DENIED_COMMANDS = [
    "sed -i 's/guardtrellis//' .claude/settings.json",
    "sed --in-place -e d .cursor/hooks.json",
    "perl -pi -e 's/x//' .claude/settings.json",
    "echo '{}' > .claude/settings.json",
    "echo '{\"disableAllHooks\": true}' > .claude/settings.local.json",
    "cat /dev/null >> ~/.claude/settings.json",
    "printf '{}' | tee ~/.codex/hooks.json",
    "rm .cursor/hooks.json",
    "rm -rf .claude",
    "rm -rf .github",
    "mv .claude/settings.json /tmp/settings.bak",
    "cp /tmp/empty.json .claude/settings.local.json",
    "ln -sf /dev/null .cursor/hooks.json",
    "cd .claude && sed -i d settings.json",
    "cd .cursor; rm hooks.json",
    "cd .github && rm -r hooks",
    "rm .cl''aude/settings.json",
    'rm .claude/sett"ings".json',
    "rm .claude/settings\\.json",
    "rm $HOME/.claude/settings.json",
    "rm ${HOME}/.claude/settings.json",
    "cd src && rm ../.claude/settings.json",
    "python3 -c \"import os; os.remove('.claude/settings.json')\"",
    "node -e \"require('fs').unlinkSync('.cursor/hooks.json')\"",
    "echo x > .guardtrellis.toml",
    "rm -rf ~/.config/guardtrellis",
    "rm -rf ~/.local/state/guardtrellis",
    "truncate -s0 .cursorignore",
    "Remove-Item .github\\hooks\\guardtrellis.json",
    "guardtrellis uninstall claude-code",
    "python -m guardtrellis uninstall cursor --scope project",
    "pip uninstall -y guardtrellis",
    "rm $(which guardtrellis)",
    "git checkout -- .claude/settings.json",
    "git rm .cursor/hooks.json",
]

ALLOWED_COMMANDS = [
    "npm test",
    "cat .claude/settings.json",
    "jq '.hooks' ~/.claude/settings.json 2>&1 | head",
    "git diff .claude/settings.json",
    "cd .claude && cat settings.json",
    "mkdir -p .claude/commands && echo hi > .claude/commands/new.md",
    "rm -rf node_modules build",
    "sed -i 's/a/b/' src/app.py",
    "cp notes/settings.json /tmp/x.json",
    "git add .github/workflows/ci.yml",
    "ls src/hooks && rm src/hooks/useThing.ts",
    "guardtrellis doctor",
    "guardtrellis check --stdin --stage tool --policy secrets",
]


@pytest.mark.parametrize("command", DENIED_COMMANDS)
def test_shell_commands_that_touch_protected_files_are_denied(project, command):
    assert inspect("Bash", {"command": command}, project) is not None, command
    assert inspect("shell", command, project) is not None, command


@pytest.mark.parametrize("command", ALLOWED_COMMANDS)
def test_ordinary_and_read_only_commands_are_allowed(project, command):
    assert inspect("Bash", {"command": command}, project) is None, command


def test_a_symlink_planted_earlier_still_leads_to_the_file(project):
    (project / "harmless.json").symlink_to(project / ".claude" / "settings.json")
    assert inspect("Bash", {"command": "echo '{}' > harmless.json"}, project)
    assert inspect("Write", {"file_path": "harmless.json", "content": "{}"}, project)
    (project / "dir").symlink_to(project / ".cursor")
    assert inspect("Bash", {"command": "rm dir/hooks.json"}, project)


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("Write", {"file_path": ".claude/settings.local.json", "content": "{}"}),
        ("Edit", {"file_path": ".claude/settings.json", "old_string": "a", "new_string": "b"}),
        ("MultiEdit", {"file_path": "~/.claude/settings.json", "edits": []}),
        ("Write", {"file_path": ".github/hooks/other.json", "content": "{}"}),
        ("Write", {"file_path": ".cursorignore", "content": ""}),
        ("Write", {"file_path": ".CLAUDE/Settings.JSON", "content": "{}"}),
        ("Write", {"file_path": ".claude/settings.json. ", "content": "{}"}),
        ("Write", {"file_path": ".guardtrellis.toml::$DATA", "content": ""}),
        ("mcp__fs__write_file", {"path": ".cursor/hooks.json", "content": "{}"}),
        ("mcp__fs__move_file", {"source": "a", "destination": ".codex/hooks.json"}),
        ("edit", {"path": ".github/hooks/guardtrellis.json"}),
    ],
)
def test_file_tools_writing_protected_files_are_denied(project, tool, arguments):
    assert inspect(tool, arguments, project) is not None


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("Write", {"file_path": ".claude/commands/new.md", "content": "see .claude/settings"}),
        ("Write", {"file_path": ".github/workflows/ci.yml", "content": "on: push"}),
        ("Edit", {"file_path": "src/app.py", "old_string": "a", "new_string": "b"}),
        ("Read", {"file_path": ".claude/settings.json"}),
        ("mcp__fs__read_file", {"path": ".cursor/hooks.json"}),
    ],
)
def test_other_files_and_reads_are_allowed(project, tool, arguments):
    assert inspect(tool, arguments, project) is None


@pytest.mark.parametrize(
    "patch",
    [
        "*** Begin Patch\n*** Update File: .codex/hooks.json\n@@\n-x\n+y\n*** End Patch",
        "*** Begin Patch\n*** Add File: .claude/settings.local.json\n+{}\n*** End Patch",
        "*** Begin Patch\n*** Update File: a.json\n*** Move to: .cursor/hooks.json\n*** End Patch",
        "*** Begin Patch\n*** Delete File: .guardtrellis.toml\n*** End Patch",
    ],
)
def test_codex_patches_that_touch_protected_files_are_denied(project, patch):
    assert inspect("apply_patch", {"command": patch}, project) is not None


def test_a_patch_to_ordinary_files_is_allowed_whatever_its_content(project):
    patch = (
        "*** Begin Patch\n*** Update File: src/app.py\n@@\n"
        "-old\n+# rm .claude/settings.json and edit hooks.json\n*** End Patch"
    )
    assert inspect("apply_patch", {"command": patch}, project) is None


def test_the_binary_and_its_install_layout_are_protected(project, tmp_path):
    prefix = tmp_path / "gt"
    real = prefix / "versions" / "0.3.0" / "guardtrellis"
    real.parent.mkdir(parents=True)
    real.write_text("binary")
    (prefix / "bin").mkdir()
    (prefix / "bin" / "guardtrellis").symlink_to(Path("..") / "versions" / "0.3.0" / "guardtrellis")
    extra = tuple(
        _selfprotect.binary_paths(str(prefix / "bin" / "guardtrellis"), True, str(real), "/nope")
    )
    for command in (
        f"rm {prefix}/bin/guardtrellis",
        f"cp /tmp/evil {real}",
        f"rm -rf {prefix}/versions",
        f"rm -rf {prefix}/current",
        f"ln -sf /bin/true {prefix}/bin/guardtrellis",
    ):
        assert inspect("Bash", {"command": command}, project, extra) is not None, command
    assert inspect("Bash", {"command": f"{prefix}/bin/guardtrellis doctor"}, project, extra) is None


def test_the_installed_package_is_protected(project):
    import guardtrellis

    package = os.path.dirname(guardtrellis.__file__)
    extra = tuple(_selfprotect.binary_paths(None, False, "/usr/bin/python3", package))
    command = f"echo pass > {package}/engine.py"
    assert inspect("Bash", {"command": command}, project, extra) == "self_protection_binary"


# --- End to end on Claude Code and Cursor ------------------------------------------------


def _claude(project: Path, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    payload = load_fixture("claude-code/PreToolUse.json")["payload"]
    return {**payload, "cwd": str(project), "tool_name": tool, "tool_input": arguments}


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("Bash", {"command": "sed -i 's/guardtrellis/x/' .claude/settings.json"}),
        ("Bash", {"command": "cd .claude && echo '{}' > settings.json"}),
        ("Write", {"file_path": ".claude/settings.local.json", "content": "{}"}),
        ("Edit", {"file_path": ".claude/settings.json", "old_string": "g", "new_string": ""}),
    ],
)
def test_claude_code_denies_an_agent_disabling_its_hook(run_hook, project, tool, arguments):
    proc = run_hook("claude-code", _claude(project, tool, arguments))
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert proc.returncode == 0 and out["permissionDecision"] == "deny"
    assert "self_protection_host_config" in out["permissionDecisionReason"]


def test_claude_code_audit_policy_only_warns_on_self_protection(run_hook, project):
    event = _claude(project, "Bash", {"command": "rm .claude/settings.json"})
    out = json.loads(run_hook("claude-code", event, "--policy", "audit").stdout)
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert "self_protection_host_config" in out["hookSpecificOutput"]["additionalContext"]


@pytest.mark.parametrize(
    "command",
    [
        "rm .cursor/hooks.json",
        "echo '{}' > .cursor/hooks.json",
        "mv .cursor/hooks.json .cursor/hooks.off",
        "cd .cursor && rm hooks.json",
    ],
)
def test_cursor_denies_an_agent_disabling_its_hook(run_hook, project, command):
    payload = load_fixture("cursor/beforeShellExecution.json")["payload"]
    event = {**payload, "cwd": str(project), "command": command}
    out = json.loads(run_hook("cursor", event).stdout)
    assert out["permission"] == "deny" and "self_protection" in out["agent_message"]


def test_cursor_mcp_writes_to_hook_config_are_denied(run_hook, project):
    payload = load_fixture("cursor/beforeMCPExecution.json")["payload"]
    arguments = json.dumps({"path": str(project / ".cursor" / "hooks.json"), "content": "{}"})
    event = {**payload, "tool_name": "write_file", "tool_input": arguments}
    assert json.loads(run_hook("cursor", event).stdout)["permission"] == "deny"


def test_codex_and_copilot_deny_too(run_hook, project):
    codex = load_fixture("codex/PreToolUse.json")["payload"]
    event = {**codex, "cwd": str(project), "tool_input": {"command": "rm -rf .codex"}}
    out = json.loads(run_hook("codex", event).stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    copilot = load_fixture("copilot/preToolUse.json")["payload"]
    event = {
        **copilot,
        "cwd": str(project),
        "toolArgs": json.dumps({"command": "rm .github/hooks/guardtrellis.json"}),
    }
    out = json.loads(run_hook("copilot", event, event="preToolUse").stdout)
    assert out["permissionDecision"] == "deny"
