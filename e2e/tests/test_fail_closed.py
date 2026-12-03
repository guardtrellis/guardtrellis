"""Fail closed, on every host event: the binary runs but cannot decide (malformed,
truncated or oversized stdin, JSON of the wrong shape, an unsupported protocol, an unknown
event), also under audit, or cannot run at all (missing, not executable). See
harness/failclosed.py for what is judged."""

from __future__ import annotations

import pytest

from harness import failclosed, payloads, scenario, spec

OVERSIZED_FAST = (
    "claude-code/PreToolUse/Bash",
    "codex/UserPromptSubmit/prompt",
    "copilot/preToolUse/cli-bash",
    "cursor/beforeShellExecution/shell",
)
_TEMPLATES = pytest.StashKey[dict[str, scenario.Installed]]()


def _variants(tier: str) -> list[payloads.Variant]:
    if tier == "full":
        return list(payloads.VARIANTS)
    chosen: dict[str, payloads.Variant] = {}
    for variant in payloads.VARIANTS:
        chosen.setdefault(f"{variant.host}/{variant.event_key}", variant)
    return list(chosen.values()) + [v for v in payloads.VARIANTS if v.id == "claude-code/PostToolUse/mcp"]


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "failure" in metafunc.fixturenames:
        tier = metafunc.config.getoption("--e2e-tier")
        cases = [
            (variant, mode)
            for variant in _variants(tier)
            for mode in failclosed.MODES
            if not (mode == "oversized" and tier != "full" and variant.id not in OVERSIZED_FAST)
        ]
        metafunc.parametrize("failure", cases, ids=[f"{v.id}|{m}" for v, m in cases])


@pytest.fixture
def failure_template(request, binary, tmp_path_factory, need, failure):
    variant, _ = failure
    need(f"install:{variant.host}", f"hook:{variant.host}")
    cache = request.config.stash.setdefault(_TEMPLATES, {})
    if variant.host not in cache:
        cache[variant.host] = scenario.install_template(binary, variant.host, tmp_path_factory.mktemp("fc"))
    return cache[variant.host]


def test_fail_closed(failure, failure_template, binary, sandbox, canaries, record) -> None:
    variant, mode = failure
    outcome = failclosed.run_case(variant, mode, sandbox, failure_template, binary.argv[0], canaries)
    record(
        kind="fail-closed",
        name=f"{variant.id} {mode}",
        host=variant.host,
        event=variant.event_key,
        channel=variant.channel,
        status=outcome.status,
        observed=outcome.observed,
        expected=outcome.expected,
        outside_check=outcome.outside,
        note="; ".join(
            outcome.problems[:3] + outcome.notes[:2] + [f"outside check unchecked: {u}" for u in outcome.unchecked[:1]]
        ),
    )
    if outcome.problems:
        pytest.fail(f"{variant.id} {mode}: " + "; ".join(outcome.problems), pytrace=False)
    if outcome.expected == "gap":
        pytest.xfail(f"documented gap ({outcome.observed}): " + "; ".join(outcome.notes[-2:]))


def test_failure_semantics_follow_the_spec_tables() -> None:
    # Codex 0.173+: onFailure: "block" on every event, the arm's entries set it.
    assert spec.hook_failure_blocks("codex") == "blocks"
    assert spec.failure_cell("codex", "PostToolUse").startswith("Proceeds, unless the handler sets `onFailure")
    assert all(spec.failure_blocks("codex", e) for e in spec.host_events("codex"))
    assert spec.failure_cell("copilot", "preToolUse").startswith("A crash or non-zero exit denies")
    assert spec.failure_blocks("copilot", "preToolUse") and not spec.failure_blocks("copilot", "postToolUse")
    assert spec.failure_cell("cursor", "beforeShellExecution").startswith("Proceeds unless `failClosed")
    assert not spec.failure_blocks("cursor", "postToolUse:mcp")
    assert "already ran" in spec.failure_cell("claude-code", "PostToolUse")
    assert spec.failure_blocks("claude-code", "PreToolUse") and not spec.failure_blocks("claude-code", "PostToolUse")
