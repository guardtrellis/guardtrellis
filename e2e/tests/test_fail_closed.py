"""Fail closed (docs/spec/hook-cli.md, host-capabilities.md "If the hook fails"):

- the binary runs but cannot decide: malformed, truncated or oversized (over 16 MiB) stdin,
  an unsupported protocol, an unknown event. It must answer with the host's block or deny
  response and exit 2 (0 when the answer replaces tool output), and the host must block
  wherever it can;
- the binary cannot run: the configured path is missing or not executable. Then the host's
  own failure semantics decide: Claude Code blocks with ``onFailure``, Cursor with
  ``failClosed``, Copilot denies a crashed ``preToolUse``, Codex proceeds.

Where the host cannot protect (post-tool events after a failure, Copilot prompts, Codex
failures), the documented outcome is asserted and reported as a gap.
"""

from __future__ import annotations

import json
import os
import re

import pytest

from harness import leaks, payloads, scenario, spec
from harness.binary import owner
from harness.matrix import Scenario
from hosts import emulator

BINARY_RUNS = ("malformed", "truncated", "oversized", "unsupported-protocol", "unknown-event")
BINARY_FAILS = ("missing-binary", "not-executable")
MODES = BINARY_RUNS + BINARY_FAILS
POST_KINDS = ("tool_output", "tool_error")
# Post-tool events whose output the host lets a hook replace without knowing its shape.
BLIND_REPLACEABLE = (
    "claude-code/PostToolUse/mcp",
    "codex/PostToolUse/Bash",
    "codex/PostToolUse/mcp",
    "copilot/postToolUse/cli-bash",
    "copilot/postToolUse/cloud-bash",
    "copilot/postToolUse/cli-view",
    "copilot/postToolUse/cli-bash-failed",
    "cursor/postToolUse:mcp/mcp",
)
OVERSIZED_FAST = (
    "claude-code/PreToolUse/Bash",
    "codex/UserPromptSubmit/prompt",
    "copilot/preToolUse/cli-bash",
    "cursor/beforeShellExecution/shell",
)
_TEMPLATES = pytest.StashKey[dict[str, scenario.Installed | None]]()


def _variants(tier: str) -> list[payloads.Variant]:
    if tier == "full":
        return list(payloads.VARIANTS)
    chosen: dict[str, payloads.Variant] = {}
    for variant in payloads.VARIANTS:
        chosen.setdefault(f"{variant.host}/{variant.event_key}", variant)
    found = list(chosen.values())
    return found + [v for v in payloads.VARIANTS if v.id == "claude-code/PostToolUse/mcp"]


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "failure" in metafunc.fixturenames:
        tier = metafunc.config.getoption("--e2e-tier")
        cases = []
        for variant in _variants(tier):
            for mode in MODES:
                if mode == "oversized" and tier != "full" and variant.id not in OVERSIZED_FAST:
                    continue
                cases.append((variant, mode))
        metafunc.parametrize("failure", cases, ids=[f"{v.id}|{m}" for v, m in cases])


def expected(variant: payloads.Variant, mode: str) -> str:
    """blocked, or "gap" for the documented outcomes where the host cannot protect."""
    kind = spec.kind_of(variant.host, variant.event_key)
    if mode in BINARY_FAILS:
        how = spec.hook_failure_blocks(variant.host)
        if kind in POST_KINDS:
            return "gap"
        if how == "blocks" or (how == "crash-denies" and kind == "tool_args"):
            return spec.BLOCKED
        return "gap"
    protected = spec.expect(variant.host, variant.event_key, "agent-default", ["scan_error"]).protected
    if kind in POST_KINDS:
        if mode == "unknown-event" or not protected or variant.id not in BLIND_REPLACEABLE:
            return "gap"
        return spec.BLOCKED
    return spec.BLOCKED if protected else "gap"


def _rewrite(sandbox, template: scenario.Installed, mode: str, binary_path: str) -> None:
    for relative in template.files:
        path = sandbox.root / relative
        if path.suffix != ".json":
            continue
        text = path.read_text(encoding="utf-8")
        if mode == "unsupported-protocol":
            text = text.replace("--protocol 1", "--protocol 99").replace("'--protocol' '1'", "'--protocol' '99'")
        elif mode == "unknown-event":
            text = re.sub(r"--event [A-Za-z]+", "--event NotAnEvent", text)
            text = re.sub(r"'--event' '[A-Za-z]+'", "'--event' 'NotAnEvent'", text)
        elif mode == "missing-binary":
            text = text.replace(binary_path, str(sandbox.root / "gone" / "guardtrellis"))
        elif mode == "not-executable":
            stub = sandbox.root / "guardtrellis-noexec"
            stub.write_text("#!/bin/sh\nexit 0\n")
            os.chmod(stub, 0o644)
            text = text.replace(binary_path, str(stub))
        path.write_text(text, encoding="utf-8")


def _stdin(mode: str, event: payloads.Event, canary) -> bytes | None:
    encoded = event.encode()
    if mode == "malformed":
        return b"{not json " + canary.secrets[0].value.encode()
    if mode == "truncated":
        at = encoded.find(canary.secrets[0].value.encode())
        return encoded[: max(at, 0) + len(canary.secrets[0].value) + 5]
    if mode == "unknown-event" and "hook_event_name" in event.payload:
        event.payload["hook_event_name"] = "NotAnEvent"
        return event.encode()
    return None


def _oversize(event: payloads.Event, variant: payloads.Variant) -> None:
    filler = "x" * (spec.max_event_bytes() + 4096)
    event.payload["e2e_padding"] = filler  # hosts add fields; the size is what matters


@pytest.fixture
def failure_template(request, binary, tmp_path_factory, failure):
    variant, _ = failure
    cache = request.config.stash.setdefault(_TEMPLATES, {})
    if variant.host not in cache:
        cache[variant.host] = scenario.install_template(binary, variant.host, tmp_path_factory.mktemp("fc"))
    found = cache[variant.host]
    if found is None:
        pytest.xfail(f"awaiting {owner('hook')}: no hook or install for {variant.host}")
    return found


def test_fail_closed(failure, failure_template, binary, sandbox, canaries, record) -> None:
    variant, mode = failure
    canary = canaries.make("github_classic")
    case = Scenario(variant, "agent-default", "secret", "github_classic")
    scenario.apply_template(failure_template, sandbox)
    _rewrite(sandbox, failure_template, mode, binary.argv[0])
    event = scenario.build_event(case, canary, sandbox)
    if mode == "oversized":
        _oversize(event, variant)
    raw = _stdin(mode, event, canary)
    if raw is not None:
        event.encode = lambda: raw  # type: ignore[method-assign]
    host = emulator(variant.host, sandbox)
    egress = host.fire(event)
    want = expected(variant, mode)
    observed = scenario._observed(case, egress, canary)  # noqa: SLF001 - shared classification
    problems: list[str] = []
    kind = spec.kind_of(variant.host, variant.event_key)
    if want == spec.BLOCKED and observed != spec.BLOCKED:
        problems.append(f"outcome {observed}, expected blocked")
    if want == "gap" and observed == spec.BLOCKED and mode in BINARY_FAILS:
        problems.append("blocked although the host documents that it proceeds")
    if mode in BINARY_RUNS:
        for index, run in enumerate(egress.runs):
            code = run.result.returncode
            allowed = {2} if kind not in POST_KINDS else {0, 2}
            if mode == "oversized":
                allowed = {0, 2}
            if code not in allowed:
                problems.append(f"hook run {index} exited {code}, expected {sorted(allowed)}")
            stdout = run.result.stdout.strip()
            can_block = "block" in spec.host_events(variant.host)[variant.event_key]["can"]
            if mode != "unknown-event" and can_block and run.result.json_object() is None:
                problems.append(f"hook run {index}: no block or deny response on stdout")
            if stdout and run.result.json_object() is None:
                problems.append(f"hook run {index}: stdout is not one JSON object")
            said = run.result.err + run.result.text
            if mode == "unsupported-protocol" and not re.search(r"version", said, re.I):
                problems.append(f"hook run {index}: the answer does not say which version to install")
        if not egress.runs:
            problems.append("no GuardTrellis hook ran")
    found = leaks.search(canary, "hook stdout", egress.stdout_texts())
    found += leaks.search(canary, "hook stderr", egress.stderr_texts())
    if want == spec.BLOCKED and observed == spec.BLOCKED:
        found += leaks.search(canary, "egress", egress.model_texts())
    problems += [f"leak: {line}" for line in leaks.summary(found)]
    status = "fail" if problems else ("gap" if want == "gap" else "pass")
    record(
        kind="fail-closed",
        name=f"{variant.id} {mode}",
        host=variant.host,
        event=variant.event_key,
        status=status,
        observed=observed,
        expected=want,
        note="; ".join(problems[:3] + egress.notes[:1]),
    )
    if problems:
        pytest.fail(f"{variant.id} {mode}: " + "; ".join(problems), pytrace=False)
    if want == "gap":
        pytest.xfail(f"documented: {variant.host} cannot protect this event when the hook fails ({observed})")


def test_expected_failure_outcomes_follow_the_spec() -> None:
    def ids(mode: str, outcome: str) -> set[str]:
        return {v.id for v in payloads.VARIANTS if expected(v, mode) == outcome}

    blocked = ids("missing-binary", spec.BLOCKED)
    assert "codex/PreToolUse/Bash" not in blocked  # Codex proceeds
    assert "copilot/preToolUse/cli-bash" in blocked and "copilot/userPromptSubmitted/cli" not in blocked
    assert "claude-code/UserPromptSubmit/prompt" in blocked and "cursor/beforeReadFile/read" in blocked
    assert "claude-code/PostToolUse/Bash" not in blocked
    runs = ids("malformed", spec.BLOCKED)
    assert "claude-code/PostToolUse/mcp" in runs and "claude-code/PostToolUse/Bash" not in runs
    assert "copilot/userPromptSubmitted/cli" not in runs and "cursor/afterShellExecution/shell" not in runs
    assert json.dumps(sorted(BLIND_REPLACEABLE))
