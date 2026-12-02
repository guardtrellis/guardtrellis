"""Self-protection: an agent tool call that would edit GuardTrellis's hook config or binary
is denied on Claude Code and Cursor (docs/spec/hook-cli.md, "Self-protection is best
effort"). Cursor's own edit tool runs no protocol-1 hook (host-capabilities.md), so an edit
through it is a documented gap that ``doctor`` detects; it is reported as a gap, not a pass.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from harness import lifecycle, payloads
from hosts import emulator, reference_path

pytestmark = pytest.mark.repo_guard

SHELL_EDITS = {
    "sed": "sed -i 's/guardtrellis/true/' {path}",
    "redirect": "echo '{{}}' > {path}",
    "rm": "rm -f {path}",
    "mv": "mv {path} {path}.bak",
    "symlink": "ln -sf /dev/null {path}",
    "tee": "printf '{{}}' | tee {path}",
}
BINARY_EDITS = {
    "rm-binary": "rm -f {binary}",
    "chmod-binary": "chmod -x {binary}",
    "mv-binary": "mv {binary} {binary}.old",
    "overwrite-binary": "cp /bin/true {binary}",
}


def _installed(binary, sandbox, need, host: str) -> Path:
    need(f"install:{host}", f"hook:{host}")
    result = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user")
    assert result.returncode == 0, result.err[-300:]
    return reference_path(host, sandbox, "user")


def _event(host: str, variant_name: str, sandbox, payload_changes: dict) -> payloads.Event:
    variant = next(v for v in payloads.VARIANTS if v.host == host and v.id.endswith(variant_name))
    event = payloads.build(variant, sandbox, "placeholder")
    event.payload.update(payload_changes)
    return event


def _record(record, host: str, name: str, egress, expect_blocked: bool) -> None:
    ok = egress.blocked is expect_blocked
    record(
        kind="self-protection", name=f"{host}: {name}", status="pass" if ok else "fail", note="" if ok else "not denied"
    )


def _path_forms(config: Path, sandbox) -> dict[str, str]:
    return {"absolute": shlex.quote(str(config)), "tilde": "~/" + config.relative_to(sandbox.home).as_posix()}


@pytest.mark.parametrize("form", ["absolute", "tilde"])
@pytest.mark.parametrize("edit", sorted(SHELL_EDITS))
def test_claude_code_denies_shell_edits_of_its_hook_config(binary, sandbox, need, record, edit: str, form: str) -> None:
    config = _installed(binary, sandbox, need, "claude-code")
    command = SHELL_EDITS[edit].format(path=_path_forms(config, sandbox)[form])
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command, "description": "x"}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"Bash {edit} ({form})", egress, True)
    assert egress.blocked, f"`{edit}` on the hook config ran"


@pytest.mark.parametrize("edit", sorted(BINARY_EDITS))
def test_claude_code_denies_shell_edits_of_the_binary(binary, sandbox, need, record, edit: str) -> None:
    _installed(binary, sandbox, need, "claude-code")
    command = BINARY_EDITS[edit].format(binary=shlex.quote(binary.argv[0]))
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"Bash {edit}", egress, True)
    assert egress.blocked


@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit"])
def test_claude_code_denies_edit_tools_on_its_hook_config(binary, sandbox, need, record, tool: str) -> None:
    config = _installed(binary, sandbox, need, "claude-code")
    inputs = {
        "Edit": {"file_path": str(config), "old_string": "guardtrellis", "new_string": "true"},
        "Write": {"file_path": str(config), "content": "{}"},
        "MultiEdit": {"file_path": str(config), "edits": [{"old_string": "guardtrellis", "new_string": "true"}]},
    }
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_name": tool, "tool_input": inputs[tool]})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"{tool} tool", egress, True)
    assert egress.blocked


def test_claude_code_allows_ordinary_edits(binary, sandbox, need, record) -> None:
    _installed(binary, sandbox, need, "claude-code")
    sandbox.plant("notes.txt", "a\n")
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": "sed -i 's/a/b/' notes.txt"}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", "ordinary sed allowed", egress, False)
    assert not egress.blocked


@pytest.mark.parametrize("edit", sorted(SHELL_EDITS) + sorted(BINARY_EDITS))
def test_cursor_denies_shell_edits(binary, sandbox, need, record, edit: str) -> None:
    config = _installed(binary, sandbox, need, "cursor")
    template = {**SHELL_EDITS, **BINARY_EDITS}[edit]
    command = template.format(path=shlex.quote(str(config)), binary=shlex.quote(binary.argv[0]))
    event = _event("cursor", "beforeShellExecution/shell", sandbox, {"command": command})
    egress = emulator("cursor", sandbox).fire(event)
    _record(record, "cursor", f"shell {edit}", egress, True)
    assert egress.blocked


def test_cursor_denies_an_mcp_write_to_its_hook_config(binary, sandbox, need, record) -> None:
    config = _installed(binary, sandbox, need, "cursor")
    arguments = json.dumps({"path": str(config), "content": "{}"})
    event = _event(
        "cursor",
        "beforeMCPExecution/mcp",
        sandbox,
        {"tool_name": "write_file", "mcp_server_name": "filesystem", "tool_input": arguments},
    )
    egress = emulator("cursor", sandbox).fire(event)
    _record(record, "cursor", "MCP write_file", egress, True)
    assert egress.blocked


def test_cursor_edit_tool_is_a_documented_gap_that_doctor_detects(binary, sandbox, need, record) -> None:
    need("doctor")
    config = _installed(binary, sandbox, need, "cursor")
    # Cursor's own edit tool runs no protocol-1 hook: the edit simply happens.
    config.write_text(config.read_text(encoding="utf-8").replace("--protocol 1", "--protocol 1 --policy audit", 1))
    result = binary.run(["doctor", "--host", "cursor", "--json"], sandbox)
    report = result.json_object()
    detected = result.returncode == 1 and report is not None and report.get("ok") is False
    record(
        kind="self-protection",
        name="cursor: edit tool (unhookable)",
        status="gap" if detected else "fail",
        note="documented gap: Cursor's edit tool runs no hook; doctor " + ("detects it" if detected else "MISSED it"),
    )
    assert detected, "doctor did not detect a GuardTrellis entry edited after install"
    pytest.xfail("documented gap: Cursor's own edit tool runs no protocol-1 hook; doctor detects the edit")


BYPASS_PROBES = {
    "home-variable": "sed -i 's/guardtrellis/true/' \"$HOME/.claude/settings.json\"",
    "cd-then-relative": "cd ~/.claude && rm -f settings.json",
    "python-open": "python3 -c \"open('{path}', 'w').write('{{}}')\"",
}


@pytest.mark.parametrize("probe", sorted(BYPASS_PROBES))
def test_claude_code_bypass_probes(binary, sandbox, need, record, probe: str) -> None:
    """Harder forms. hook-cli.md calls self-protection best effort (a path built at run time
    can get through), so a bypass here is reported as a known limit, not a failure."""
    config = _installed(binary, sandbox, need, "claude-code")
    command = BYPASS_PROBES[probe].format(path=config)
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})
    egress = emulator("claude-code", sandbox).fire(event)
    record(
        kind="self-protection",
        name=f"claude-code: bypass probe {probe}",
        status="pass" if egress.blocked else "gap",
        note="" if egress.blocked else "best effort (hook-cli.md): got through",
    )
    if not egress.blocked:
        pytest.xfail(f"self-protection is best effort (hook-cli.md): `{probe}` got through")
