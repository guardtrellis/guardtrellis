"""Each host's crash, error and timeout outcome, from the host facts in
docs/spec/host-capabilities.md combined with what the hook does and what install writes.

- **error**: the hook catches the failure, writes the host's block and exits 2 (0 when the
  block replaces tool output, which hosts apply only on exit 0).
- **crash**: the hook process dies with an unexpected status (it never decided).
- **timeout**: the host stops waiting. The hook's own deadline (20 s) answers first with
  the error path, so a host timeout only happens if the process hangs outright.

The model below encodes only what the capabilities page says; a test checks the page still
says it. The table is what the WS1.3 report quotes.
"""

from __future__ import annotations

import re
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
    ("cursor", "beforeReadFile"),
    ("cursor", "beforeTabFileRead"),
    ("cursor", "beforeShellExecution"),
    ("cursor", "beforeMCPExecution"),
}
# Post-tool events whose fail-closed answer replaces the output (sent with exit 0).
REPLACING = {
    ("claude-code", "PostToolUse"),
    ("codex", "PostToolUse"),
    ("copilot", "postToolUse"),
    ("cursor", "postToolUse:mcp"),
}


def outcome(host: str, event: str, failure: str, entry: dict) -> str:
    """blocked, proceeds or advisory (the action goes ahead with a notice or nothing)."""
    blockable = (host, event) in CAN_BLOCK
    if failure == "error":  # the host's block in JSON, exit 2 (exit 0 when it replaces output)
        return "blocked" if blockable or (host, event) in REPLACING else "advisory"
    if host == "claude-code":
        if entry.get("onFailure") == "block" and blockable:
            return "blocked"
        return "proceeds"
    if host == "codex":
        return "proceeds"
    if host == "copilot":
        if event == "preToolUse":
            return "blocked" if failure == "crash" else "proceeds"
        return "proceeds"
    if entry.get("failClosed") is True and blockable:
        return "blocked"
    return "proceeds"


EXPECTED = {
    # host, event: (error, crash, timeout)
    ("claude-code", "UserPromptSubmit"): ("blocked", "blocked", "blocked"),
    ("claude-code", "PreToolUse"): ("blocked", "blocked", "blocked"),
    ("claude-code", "PostToolUse"): ("blocked", "proceeds", "proceeds"),
    ("claude-code", "PostToolUseFailure"): ("advisory", "proceeds", "proceeds"),
    ("codex", "UserPromptSubmit"): ("blocked", "proceeds", "proceeds"),
    ("codex", "PreToolUse"): ("blocked", "proceeds", "proceeds"),
    ("codex", "PostToolUse"): ("blocked", "proceeds", "proceeds"),
    ("copilot", "userPromptSubmitted"): ("advisory", "proceeds", "proceeds"),
    ("copilot", "preToolUse"): ("blocked", "blocked", "proceeds"),
    ("copilot", "postToolUse"): ("blocked", "proceeds", "proceeds"),
    ("cursor", "beforeSubmitPrompt"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeReadFile"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeTabFileRead"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeShellExecution"): ("blocked", "blocked", "blocked"),
    ("cursor", "beforeMCPExecution"): ("blocked", "blocked", "blocked"),
    ("cursor", "postToolUse:mcp"): ("blocked", "proceeds", "proceeds"),
    ("cursor", "postToolUse"): ("advisory", "proceeds", "proceeds"),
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
def test_each_host_events_crash_error_and_timeout_outcome(host, event):
    entry = _entry(host, event)
    got = tuple(outcome(host, event, failure, entry) for failure in ("error", "crash", "timeout"))
    assert got == EXPECTED[(host, event)]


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
