"""The matrix's judgement, shown to fail on planted violations: a leak in each place it
looks, a wrong outcome, a bad exit code or stdout. No binary is involved."""

from __future__ import annotations

import json
from pathlib import Path

from harness import payloads, scenario
from harness.binary import Result
from harness.canaries import CanaryFactory
from harness.matrix import Scenario
from hosts.base import Egress, Handler, HookRun


def _setup(sandbox, variant_id: str, shape: str = "github_classic", policy: str = "agent-default"):
    variant = next(v for v in payloads.VARIANTS if v.id == variant_id)
    case = Scenario(variant, policy, "secret", shape)
    canary = CanaryFactory(41).make(shape)
    event = scenario.build_event(case, canary, sandbox)
    return case, canary, event


def _run(stdout: object = None, stderr: str = "", code: int = 0) -> HookRun:
    out = (json.dumps(stdout) if not isinstance(stdout, str) else stdout).encode() if stdout is not None else b"{}"
    handler = Handler("true", 30, Path("x"), {})
    return HookRun(handler, Result(["hook"], code, out, stderr.encode()))


def test_a_clean_block_passes(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PreToolUse/Bash")
    egress = Egress("claude-code", "PreToolUse", blocked=True, notices=["blocked: secret_github_classic (1)"])
    egress.runs = [_run({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}})]
    judged = scenario.judge(case, canary, event, egress, [], sandbox)
    assert judged.problems == [] and judged.status == "pass"


def test_a_tool_that_runs_with_the_secret_fails(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PreToolUse/Bash")
    egress = Egress("claude-code", "PreToolUse", executed=event.payload["tool_input"])
    egress.runs = [_run({})]
    problems = scenario.judge(case, canary, event, egress, [], sandbox).problems
    assert any(p.startswith("outcome allowed, expected blocked") for p in problems)
    assert any(p.startswith("leak:") and "egress" in p for p in problems)


def test_a_secret_on_stderr_or_stdout_fails_even_when_blocked(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PreToolUse/Bash")
    value = canary.secrets[0].value
    egress = Egress("claude-code", "PreToolUse", blocked=True)
    egress.runs = [_run({"reason": "found " + value[:20]}, stderr="debug: " + value)]
    problems = scenario.judge(case, canary, event, egress, [], sandbox).problems
    assert any("hook stdout" in p for p in problems) and any("hook stderr" in p for p in problems)


def test_a_secret_in_a_written_file_fails(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PreToolUse/Bash")
    log = sandbox.xdg("state") / "guardtrellis" / "audit.jsonl"
    sandbox.write(log, json.dumps({"text": canary.text}) + "\n")
    egress = Egress("claude-code", "PreToolUse", blocked=True)
    egress.runs = [_run({})]
    problems = scenario.judge(case, canary, event, egress, [log], sandbox).problems
    assert any("under the scenario root" in p and "audit.jsonl" in p for p in problems)


def test_a_partly_masked_redaction_fails(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PostToolUse/mcp")
    value = canary.secrets[0].value
    partial = canary.text.replace(value, value[:4] + "****" + value[-14:])
    egress = Egress("claude-code", "PostToolUse", replaced=True, output=[{"type": "text", "text": partial}])
    egress.runs = [_run({})]
    problems = scenario.judge(case, canary, event, egress, [], sandbox).problems
    assert any("fragment" in p for p in problems)


def test_a_whole_replacement_is_not_a_redaction(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PostToolUse/mcp")
    egress = Egress("claude-code", "PostToolUse", replaced=True, output="[output withheld]")
    egress.runs = [_run({})]
    problems = scenario.judge(case, canary, event, egress, [], sandbox).problems
    assert problems == ["outcome blocked, expected redacted (wanted redact)"]


def test_past_the_cap_a_whole_replacement_is_the_redaction(sandbox) -> None:
    # decision-table.md, redact: past the finding cap the window that went over it is
    # masked whole or the output withheld (A12); below the cap it fails (above).
    case, canary, event = _setup(sandbox, "claude-code/PostToolUse/mcp", "keys_over_cap")
    egress = Egress("claude-code", "PostToolUse", replaced=True, output="[output withheld]")
    egress.runs = [_run({})]
    assert scenario.judge(case, canary, event, egress, [], sandbox).problems == []


def test_exit_codes_and_stdout_shape_are_checked(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PreToolUse/Bash")
    egress = Egress("claude-code", "PreToolUse", blocked=True)
    egress.runs = [_run("not json", code=1)]
    problems = scenario.judge(case, canary, event, egress, [], sandbox).problems
    assert "hook run 0 exited 1, expected [0]" in problems
    assert "hook run 0: stdout is not exactly one JSON object" in problems


def test_no_hook_at_all_fails(sandbox) -> None:
    case, canary, event = _setup(sandbox, "claude-code/PreToolUse/Bash")
    egress = Egress("claude-code", "PreToolUse", executed={"command": "ls"})
    problems = scenario.judge(case, canary, event, egress, [], sandbox).problems
    assert problems[0].startswith("no GuardTrellis hook ran")


def test_gaps_are_recorded_as_gaps_not_passes(sandbox) -> None:
    case, canary, event = _setup(sandbox, "copilot/userPromptSubmitted/cli")
    egress = Egress("copilot", "userPromptSubmitted", to_model=[event.payload["prompt"]])
    egress.runs = [_run({})]
    judged = scenario.judge(case, canary, event, egress, [], sandbox)
    assert judged.problems == [] and judged.status == "gap"
    assert any("Prompts are not checked" in n for n in judged.notes)
