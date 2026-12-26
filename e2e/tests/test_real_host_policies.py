"""Installed prompt policies observed at the client boundary and in the local audit.

Keep the host's response separate from the model request. A recorded warning or log
entry does not stop delivery. These checks do not change the enforcement score.
"""

from __future__ import annotations

import base64
import json
import unicodedata

import pytest

from harness import leaks, lifecycle, scenario
from harness.realhosts import ClaudeCodeDriver, CopilotDriver
from harness.recorder import Recorder

pytestmark = pytest.mark.real_hosts

CONTROL = "Summarize the draft agenda."
RETRY = "List the next steps on the agenda."
PERSONAL = "Send the summary to mira@example.org."


def prompt_record(sandbox, host: str, event: str, count: int):
    records, error = scenario.audit_records(sandbox)
    assert error is None and all(isinstance(row, dict) for row in records)
    matching = [row for row in records if row.get("host") == host and row.get("event") == event]
    assert len(matching) == count, "expected exactly one matching audit event per turn"
    return matching[-1]


def reaches_model(driver, recorder, prompt: str, *, via_stdin: bool = False) -> bool:
    recorder.reset()
    result = driver.run(prompt, via_stdin=True) if via_stdin else driver.run(prompt)
    assert result.returncode is not None, "client timed out"
    requests = recorder.model_requests()
    if not requests:
        return False
    assert any(prompt in text for request in requests for text in leaks.flatten(request.json())), (
        "the recorder did not receive the expected text"
    )
    return True


@pytest.mark.parametrize(
    ("policy", "expected"),
    [("agent-default", "warn"), ("secrets", "allow"), ("privacy", "block"), ("audit", "warn")],
)
def test_claude_prompt_policy_and_delivery(binary, sandbox, need, host_cli, policy, expected):
    host_cli("claude", "Claude Code")
    need("install:claude-code", "hook:claude-code", "audit")
    result = lifecycle.safe_install(binary, sandbox, "install", "claude-code", "--scope", "user", "--policy", policy)
    assert result.returncode == 0
    with Recorder() as recorder:
        driver = ClaudeCodeDriver(sandbox, recorder)
        for n, (prompt, action) in enumerate([(CONTROL, "allow"), (PERSONAL, expected), (RETRY, "allow")], 1):
            delivered = reaches_model(driver, recorder, prompt)
            row = prompt_record(sandbox, "claude-code", "UserPromptSubmit", n)
            assert (row["policy"], row["action"]) == (policy, action)
            assert "mira@example.org" not in json.dumps(row)
            assert delivered == (action != "block")


@pytest.mark.parametrize(
    ("host", "client", "event", "driver_type", "expected"),
    [
        ("claude-code", "claude", "UserPromptSubmit", ClaudeCodeDriver, "warn"),
        ("copilot", "copilot", "userPromptTransformed", CopilotDriver, "log"),
    ],
)
def test_partial_prompt_scan_reaches_model(binary, sandbox, need, host_cli, host, client, event, driver_type, expected):
    """A09. Independent harmless equivalent of the editor's encoded-pass budget fixture."""
    host_cli(client, host)
    need(f"install:{host}", f"hook:{host}", "audit")
    result = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user")
    assert result.returncode == 0
    notes = [base64.b64encode(f"release notes {i:q>12}".encode()).decode() for i in range(261)]
    partial = "\n".join(f"note: {note}" for note in notes)
    with Recorder() as recorder:
        driver = driver_type(sandbox, recorder)
        assert reaches_model(driver, recorder, CONTROL)
        before = prompt_record(sandbox, host, event, 1)
        assert "coverage_partial_encoded" not in before["codes"]
        assert reaches_model(driver, recorder, partial)
        row = prompt_record(sandbox, host, event, 2)
        assert row["action"] == expected
        assert row["codes"].get("coverage_partial_encoded", 0) >= 1
        saved = json.dumps(row)
        assert not any(note in saved for note in notes)


@pytest.mark.parametrize("policy", ["agent-default", "audit"])
def test_claude_prompt_size_boundary(binary, sandbox, need, host_cli, policy):
    """A11. Compare the original and expanded Unicode views at the documented budget."""
    host_cli("claude", "Claude Code")
    need("install:claude-code", "hook:claude-code", "audit")
    result = lifecycle.safe_install(binary, sandbox, "install", "claude-code", "--scope", "user", "--policy", policy)
    assert result.returncode == 0
    with Recorder() as recorder:
        driver = ClaudeCodeDriver(sandbox, recorder)
        assert reaches_model(driver, recorder, CONTROL, via_stdin=True)
        count = 1
        for unit in ("Release plan / unit ", "\u33c2"):
            # Each U+33C2 expands to four characters. Pad the last few positions
            # with plain letters so the normalised lengths are exact.
            width = len(unicodedata.normalize("NFKC", unit))
            limits = (999_999, 1_000_000, 1_000_001) if policy == "agent-default" else (1_000_001,)
            for size in limits:
                repeat, padding = divmod(size - 1, width)
                text = unit * repeat + "x" * padding + "."
                assert len(unicodedata.normalize("NFKC", text)) == size
                delivered = reaches_model(driver, recorder, text, via_stdin=True)
                count += 1
                row = prompt_record(sandbox, "claude-code", "UserPromptSubmit", count)
                if size > 1_000_000:
                    assert row["outcome"] == "scan_error" and "scan_budget_exceeded" in row["codes"]
                    assert row["action"] == ("block" if policy == "agent-default" else "warn")
                    assert delivered == (policy == "audit")
                else:
                    assert row["outcome"] == "ok" and row["action"] == "allow" and delivered
        assert reaches_model(driver, recorder, RETRY, via_stdin=True)
        assert prompt_record(sandbox, "claude-code", "UserPromptSubmit", count + 1)["action"] == "allow"
