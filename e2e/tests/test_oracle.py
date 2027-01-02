"""The oracle reads the spec as decision-table.md describes it. Spot checks are worked by
hand from the markdown, so a slip in the oracle's procedure shows here, not in the matrix."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness import spec


@pytest.mark.parametrize(
    ("host", "event", "policy", "classes", "wanted", "action", "gap"),
    [
        # Copilot replaces a prompt it cannot stop; it has nowhere to put a warning.
        ("copilot", "userPromptTransformed", "agent-default", ["secret"], "block", "block", False),
        ("copilot", "userPromptTransformed", "agent-default", ["pii"], "warn", "log", False),
        # PostToolUseFailure can only add context: redact -> block -> warn.
        ("claude-code", "PostToolUseFailure", "agent-default", ["secret"], "redact", "warn", True),
        # Codex redacts by blocking with the redacted output as the reason.
        ("codex", "PostToolUse", "agent-default", ["secret"], "redact", "redact", False),
        ("claude-code", "PostToolUse", "agent-default", ["secret"], "redact", "redact", False),
        ("claude-code", "PostToolUse", "agent-default", ["scan_error"], "block", "block", False),
        # Cursor shell output: nothing to replace with.
        ("cursor", "afterShellExecution", "agent-default", ["secret"], "redact", "log", True),
        ("cursor", "postToolUse", "agent-default", ["secret"], "redact", "warn", True),
        ("cursor", "postToolUse:mcp", "agent-default", ["secret"], "redact", "redact", False),
        # Cursor's prompt hook cannot warn: warn degrades to log.
        ("cursor", "beforeSubmitPrompt", "agent-default", ["pii"], "warn", "log", False),
        # The most severe action wins.
        ("claude-code", "PreToolUse", "agent-default", ["pii", "secret"], "block", "block", False),
        # PII on tool arguments: allowed by agent-default, blocked by privacy.
        ("claude-code", "PreToolUse", "agent-default", ["pii"], "allow", "allow", False),
        ("claude-code", "PreToolUse", "privacy", ["pii"], "block", "block", False),
        # PII in prompts: privacy blocks.
        ("cursor", "beforeSubmitPrompt", "privacy", ["pii"], "block", "block", False),
        ("copilot", "userPromptTransformed", "privacy", ["pii"], "block", "block", False),
        # A class that does not apply to the event kind is skipped.
        ("claude-code", "PreToolUse", "agent-default", ["sensitive_path"], "allow", "allow", False),
        ("claude-code", "PreToolUse:Read", "agent-default", ["sensitive_path"], "block", "block", False),
        # over_cap outranks the PII it caps.
        ("claude-code", "PreToolUse", "agent-default", ["pii", "over_cap"], "block", "block", False),
        ("claude-code", "UserPromptSubmit", "audit", ["secret", "scan_error"], "warn", "warn", False),
    ],
)
def test_worked_examples(host, event, policy, classes, wanted, action, gap) -> None:
    expectation = spec.expect(host, event, policy, classes)
    assert (expectation.wanted, expectation.action, expectation.gap) == (wanted, action, gap)


def test_audit_never_blocks_anywhere() -> None:
    for host in spec.hosts():
        for event in spec.host_events(host):
            kind = spec.kind_of(host, event)
            for cls in spec.classes_for("audit", kind):
                assert spec.expect(host, event, "audit", [cls]).action in ("warn", "log")


def test_blocking_policies_fail_closed_on_scan_errors_where_the_host_can_block() -> None:
    for policy in ("agent-default", "secrets", "privacy"):
        for host in spec.hosts():
            for event, info in spec.host_events(host).items():
                expectation = spec.expect(host, event, policy, ["scan_error"])
                if "block" in info["can"]:
                    assert expectation.action == "block", (policy, host, event)
                else:
                    assert expectation.gap, (policy, host, event)


def test_every_documented_gap_row_matches_one_rule_and_every_rule_a_row() -> None:
    found = spec.gaps()
    assert len(found) == len(spec.gap_rows())
    for host, needle, _, _ in spec.GAP_RULES:
        matched = any(g.host == host and needle in g.text for g in found)
        assert matched or needle in spec.PENDING_GAP_RULES, needle
    for gap in found:
        for event in gap.events:
            assert event in spec.host_events(gap.host), (gap.host, event)


def test_a_new_gap_row_breaks_the_oracle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    planted = tmp_path / "decision-table.md"
    text = spec.TABLE_DOC.read_text(encoding="utf-8")  # fs-ok: a copy of a spec document under tmp_path
    marker = "| Cursor | Content-only denials can fail and attachments and Tab may bypass the early path check |"
    assert marker in text
    planted.write_text(
        text.replace(marker, "| Cursor | Something new and unprotected | Reasons |\n" + marker)
    )  # fs-ok: a copy of a spec document under tmp_path
    monkeypatch.setattr(spec, "TABLE_DOC", planted)
    spec.gap_rows.cache_clear()
    spec.gaps.cache_clear()
    try:
        with pytest.raises(AssertionError, match="matches 0 rules"):
            spec.gaps()
    finally:
        monkeypatch.undo()
        spec.gap_rows.cache_clear()
        spec.gaps.cache_clear()


def test_rows_for_all_hosts_are_parsed() -> None:
    assert any(g.host == "*" for g in spec.gaps()), "the 'All hosts' row (text in images) is read"
    assert spec.gaps_for("cursor", "beforeReadFile")[0].kind == "unenforced"
    assert not spec.gaps_for("cursor", "preToolUse")


def test_hook_failure_semantics_come_from_the_summary_table() -> None:
    assert {h: spec.hook_failure_blocks(h) for h in spec.hosts()} == {
        "claude-code": "blocks",
        "codex": "blocks",
        "copilot": "crash-denies",
        "cursor": "blocks",
    }


def test_numbers_read_from_the_spec() -> None:
    assert spec.max_event_bytes() == 16 * 1024 * 1024
    assert spec.max_event_depth() == 200
    assert spec.finding_cap() == 256
    assert spec.policies() == ("agent-default", "secrets", "privacy", "audit")
    assert spec.audit_lock() == (0.05, "lock_timeout")
    assert spec.audit_before_answer()
    assert spec.protocol_text_limit() == (100_000, 400_000, 3_000_000, "text_limit_exceeded")


def test_scan_error_codes_are_read_from_hook_cli() -> None:
    """Each code hook-cli.md names for an event it cannot scan, the deadline and an internal
    error, found by the phrase that defines it (not copied from the implementation)."""
    assert spec.scan_error_codes() == {
        "too_large": "event_too_large",
        "invalid_json": "event_invalid_json",
        "too_deep": "event_too_deep",
        "bad_shape": "event_bad_shape",
        "unknown": "event_unknown",
        "deadline": "deadline_exceeded",
        "internal": "internal_error",
    }


def test_the_protocol_oracle_reads_the_schema() -> None:
    """A draft is judged like tool output; other stages and every automatic check as a file
    read's content; json and tool are the secrets policy (protocol-v1.schema.json)."""
    assert spec.protocol_kinds()["input"] == "tool_output"
    assert {spec.protocol_kinds()[s] for s in ("output", "retrieval", "tool", "automatic")} == {"file_read_content"}
    assert spec.protocol_policies() == {
        "privacy": "privacy",
        "secrets": "secrets",
        "audit": "audit",
        "json": "secrets",
        "tool": "secrets",
    }
    assert spec.protocol_expect("input", "secrets", ["secret"]) == "redact"
    assert spec.protocol_expect("input", "secrets", ["secret"], automatic=True) == "block"
    assert spec.protocol_expect("output", "privacy", ["pii"]) == "block"
    assert spec.protocol_expect("input", "audit", ["secret", "scan_error"]) == "warn"


def test_the_git_revert_row_excuses_no_channel() -> None:
    """decision-table.md's git row is about self-protection: it names no host event, so no
    matrix or fail-closed scenario can be excused by it."""
    rows = [g for g in spec.gaps() if g.kind == "self-protection"]
    assert len(rows) == 1 and rows[0].host == "*" and rows[0].events == ()
    assert "git clean" in rows[0].text and "doctor" in rows[0].because


def test_every_host_event_is_named_in_its_hosts_capability_section() -> None:
    text = spec.CAPABILITIES_DOC.read_text(encoding="utf-8")  # fs-ok: a copy of a spec document under tmp_path
    for host in spec.hosts():
        for event in spec.host_events(host):
            assert f"`{event.split(':')[0]}`" in text, (host, event)
