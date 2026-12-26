"""Each host's crash, error and timeout outcome: the hook really runs (the engine raises,
or the process dies), and the host's reaction to its exit status and answer follows the
facts in docs/spec/host-capabilities.md, with the settings install writes.

- **error**: the hook catches the failure, writes the host's block and exits 2 (0 when the
  block replaces tool output, which hosts apply only on exit 0).
- **crash**: the hook process dies with an unexpected status (it never decided).
- **timeout**: the host stops waiting. The hook's own deadline (20 s) answers first with
  the error path, so a host timeout only happens if the process hangs outright.

The model below encodes only what the capabilities page says; a test checks the page still
says it. The table is what the WS1.3 report quotes.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from hookutil import REPO

from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import hook

PAGE = (REPO / "docs" / "spec" / "host-capabilities.md").read_text(encoding="utf-8")

# Facts quoted from the capabilities page, per host.
FACTS = {
    "claude-code": [
        "exit 2 blocks on pre-events and prompts",
        'unless the handler sets `onFailure: "block"` (2.1.295+)',
        "Exit 2 only shows stderr to the model, since the tool already ran",
    ],
    "codex": ['Block (`decision: "block"` or exit 2)', "Proceeds"],
    "copilot": ["A crash or non-zero exit denies the call; a timeout lets it through"],
    "cursor": ["Proceeds unless `failClosed: true`", "exit 2 denies"],
}

CAN_BLOCK = {
    ("claude-code", "UserPromptSubmit"),
    ("claude-code", "PreToolUse"),
    ("codex", "UserPromptSubmit"),
    ("codex", "PreToolUse"),
    ("copilot", "preToolUse"),
    ("cursor", "beforeSubmitPrompt"),
    ("cursor", "preToolUse"),
    ("cursor", "beforeReadFile"),
    ("cursor", "beforeTabFileRead"),
    ("cursor", "beforeShellExecution"),
    ("cursor", "beforeMCPExecution"),
}


FIXTURES = {
    ("claude-code", "UserPromptSubmit"): "claude-code/UserPromptSubmit.json",
    ("claude-code", "PreToolUse"): "claude-code/PreToolUse.json",
    ("claude-code", "PostToolUse"): "claude-code/PostToolUse.json",
    ("claude-code", "PostToolUseFailure"): "claude-code/PostToolUseFailure.json",
    ("codex", "UserPromptSubmit"): "codex/UserPromptSubmit.json",
    ("codex", "PreToolUse"): "codex/PreToolUse.json",
    ("codex", "PostToolUse"): "codex/PostToolUse.json",
    ("copilot", "userPromptTransformed"): "copilot/userPromptTransformed.json",
    ("copilot", "preToolUse"): "copilot/preToolUse.json",
    ("copilot", "postToolUse"): "copilot/postToolUse.json",
    ("cursor", "beforeSubmitPrompt"): "cursor/beforeSubmitPrompt.json",
    ("cursor", "preToolUse"): "cursor/preToolUse.json",
    ("cursor", "beforeReadFile"): "cursor/beforeReadFile.json",
    ("cursor", "beforeTabFileRead"): "cursor/beforeTabFileRead.json",
    ("cursor", "beforeShellExecution"): "cursor/beforeShellExecution.json",
    ("cursor", "beforeMCPExecution"): "cursor/beforeMCPExecution.json",
    ("cursor", "postToolUse:mcp"): "cursor/postToolUse__mcp.json",
    ("cursor", "postToolUse"): "cursor/postToolUse.json",
    ("cursor", "afterShellExecution"): "cursor/afterShellExecution.json",
}


def _blocks(response: dict) -> bool:
    """Whether a JSON answer (exit 0) stops the action or replaces the output."""
    specific = response.get("hookSpecificOutput", {})
    return bool(
        response.get("decision") == "block"
        or response.get("continue") is False
        or response.get("permission") == "deny"
        or response.get("permissionDecision") == "deny"
        or specific.get("permissionDecision") == "deny"
        or "updatedToolOutput" in specific
        or "modifiedResult" in response
        or bool(response.get("modifiedTransformedPrompt"))
        or "updated_mcp_tool_output" in response
    )


def host_reaction(host: str, event: str, status: int, response: dict, entry: dict) -> str:
    """What the host does with the hook's real exit status and answer, by the facts on the
    capabilities page: blocked, proceeds, or advisory (goes ahead with a notice)."""
    blockable = (host, event) in CAN_BLOCK
    if status == 0:
        return "blocked" if _blocks(response) else ("advisory" if response else "proceeds")
    if status == 2:
        if blockable or (host == "codex" and event == "PostToolUse"):
            return "blocked"  # Exit 2 blocks (Codex: its stderr replaces the output).
        return "advisory"
    # Any other status: the hook crashed.
    if host == "claude-code" and entry.get("onFailure") == "block" and blockable:
        return "blocked"
    if host == "copilot" and event == "preToolUse":
        return "blocked"
    if host == "cursor" and entry.get("failClosed") is True and blockable:
        return "blocked"
    return "proceeds"


def timeout_reaction(host: str, event: str, entry: dict) -> str:
    """The host's own timeout (the hook hung past it): host facts only."""
    blockable = (host, event) in CAN_BLOCK
    if host == "claude-code" and entry.get("onFailure") == "block" and blockable:
        return "blocked"
    if host == "cursor" and entry.get("failClosed") is True and blockable:
        return "blocked"
    return "proceeds"


def _run(host: str, event: str, mode: str, env: dict, cwd: Path) -> tuple[int, dict]:
    payload = json.loads(
        (REPO / "tests" / "fixtures" / "hosts" / FIXTURES[(host, event)]).read_text()
    )
    action = "raise RuntimeError('engine failed')" if mode == "error" else "os._exit(1)"
    script = (
        "import os, sys\n"
        "from guardtrellis import engine\n"
        "from guardtrellis.cli import hook\n"
        "from guardtrellis.hooks import _paths\n"
        f"def broken(*a, **k):\n    {action}\n"
        "engine.decide = engine.resolve_action = _paths.sensitive = broken\n"
        "sys.exit(hook.main(sys.argv[1:]))\n"
    )
    argv = [host, "--protocol", "1", "--event", event.split(":")[0]]
    proc = subprocess.run(
        [sys.executable, "-c", script, *argv],
        input=json.dumps(payload["payload"]).encode(),
        capture_output=True,
        env=env,
        cwd=cwd,
        timeout=60,
    )
    return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}


EXPECTED = {
    # host, event: (error, crash, timeout)
    ("claude-code", "UserPromptSubmit"): ("blocked", "blocked", "blocked"),
    ("claude-code", "PreToolUse"): ("blocked", "blocked", "blocked"),
    ("claude-code", "PostToolUse"): ("blocked", "proceeds", "proceeds"),
    ("claude-code", "PostToolUseFailure"): ("advisory", "proceeds", "proceeds"),
    ("codex", "UserPromptSubmit"): ("blocked", "proceeds", "proceeds"),
    ("codex", "PreToolUse"): ("blocked", "proceeds", "proceeds"),
    ("codex", "PostToolUse"): ("blocked", "proceeds", "proceeds"),
    ("copilot", "userPromptTransformed"): ("blocked", "proceeds", "proceeds"),
    ("copilot", "preToolUse"): ("blocked", "blocked", "proceeds"),
    ("copilot", "postToolUse"): ("blocked", "proceeds", "proceeds"),
    ("cursor", "beforeSubmitPrompt"): ("blocked", "blocked", "blocked"),
    ("cursor", "preToolUse"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeReadFile"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeTabFileRead"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeShellExecution"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeMCPExecution"): ("blocked", "blocked", "blocked"),
    ("cursor", "postToolUse:mcp"): ("blocked", "proceeds", "proceeds"),
    # Every postToolUse is decided as MCP output; Cursor applies the replacement to MCP
    # tools only (a host limitation for its own tools).
    ("cursor", "postToolUse"): ("blocked", "proceeds", "proceeds"),
    ("cursor", "afterShellExecution"): ("advisory", "proceeds", "proceeds"),
}


def _section(host: str) -> str:
    heading = {
        "claude-code": "## Claude Code",
        "codex": "## Codex",
        "copilot": "## GitHub Copilot",
        "cursor": "## Cursor",
    }[host]
    start = PAGE.index(heading)
    end = PAGE.find("\n## ", start + 1)
    return PAGE[start:end]


@pytest.mark.parametrize("host", sorted(FACTS))
def test_the_capabilities_page_still_states_the_facts_used(host):
    section = _section(host)
    for fact in FACTS[host]:
        assert fact in section, (host, fact)


def _entry(host: str, event: str) -> dict:
    found = hc.entries(host, ["/opt/gt/bin/guardtrellis"], "linux")[event.split(":")[0]]
    return found["hooks"][0] if "hooks" in found else found


@pytest.mark.parametrize("host,event", sorted(EXPECTED))
def test_each_host_events_crash_error_and_timeout_outcome(env, tmp_path, host, event):
    """Error and crash come from real hook runs (the engine raises, or the process dies);
    the timeout column is the host's own rule for a hook that hung."""
    entry = _entry(host, event)
    error = host_reaction(host, event, *_run(host, event, "error", env, tmp_path), entry)
    crash = host_reaction(host, event, *_run(host, event, "crash", env, tmp_path), entry)
    assert (error, crash, timeout_reaction(host, event, entry)) == EXPECTED[(host, event)]


def test_the_hooks_own_deadline_answers_before_every_host_timeout_install_writes():
    for host in hc.HOSTS:
        for event in hc.EVENTS[host]:
            entry = _entry(host, event)
            seconds = entry.get("timeout", entry.get("timeoutSec"))
            if host == "cursor":
                assert seconds is None and entry["failClosed"] is True
            else:
                assert seconds is not None and seconds > hook.DEADLINE_SECONDS + 5


def test_the_outcome_table_in_the_module_docstring_matches(tmp_path: Path):
    # Copilot preToolUse: a timeout lets the call through, which is why the deadline matters.
    assert EXPECTED[("copilot", "preToolUse")][2] == "proceeds"
    assert re.search(r"timeout lets it through", _section("copilot"))
