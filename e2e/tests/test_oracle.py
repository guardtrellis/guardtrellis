"""The oracle reads the spec as decision-table.md describes it. Spot checks are worked by
hand from the markdown, so a slip in the oracle's procedure shows here, not in the matrix."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness import spec


@pytest.mark.parametrize(
    ("host", "event", "policy", "classes", "wanted", "action", "gap"),
    [
        # Copilot drops prompt-hook output: block degrades to log, a documented gap.
        ("copilot", "userPromptSubmitted", "agent-default", ["secret"], "block", "log", True),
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
    text = spec.TABLE_DOC.read_text(encoding="utf-8")
    marker = "| Cursor | A denied file read may still happen |"
    assert marker in text
    planted.write_text(text.replace(marker, "| Cursor | Something new and unprotected | Reasons |\n" + marker))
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


def test_the_gap_rows_ws13_adds_are_already_understood(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    planted = tmp_path / "decision-table.md"
    text = spec.TABLE_DOC.read_text(encoding="utf-8")
    marker = "| Cursor | A denied file read may still happen | Open bug in Cursor's `beforeReadFile` deny |"
    assert marker in text
    added = (
        "\n| Cursor | An agent can edit hook config with Cursor's own edit tool | No protocol-1 hook runs before it |"
        "\n| All hosts | Text inside images is not scanned | Image pixel data is passed through unread (no OCR) |"
    )
    planted.write_text(text.replace(marker, marker + added))
    monkeypatch.setattr(spec, "TABLE_DOC", planted)
    spec.gap_rows.cache_clear()
    spec.gaps.cache_clear()
    try:
        found = spec.gaps()
        assert {g.host for g in found} >= {"*", "cursor"}
        assert len(found) == len(spec.GAP_RULES)
    finally:
        monkeypatch.undo()
        spec.gap_rows.cache_clear()
        spec.gaps.cache_clear()


def test_hook_failure_semantics_come_from_the_summary_table() -> None:
    assert {h: spec.hook_failure_blocks(h) for h in spec.hosts()} == {
        "claude-code": "blocks",
        "codex": "proceeds",
        "copilot": "crash-denies",
        "cursor": "blocks",
    }


def test_numbers_read_from_the_spec() -> None:
    assert spec.max_event_bytes() == 16 * 1024 * 1024
    assert spec.finding_cap() == 256
    assert spec.policies() == ("agent-default", "secrets", "privacy", "audit")


def test_every_host_event_is_named_in_its_hosts_capability_section() -> None:
    text = spec.CAPABILITIES_DOC.read_text(encoding="utf-8")
    for host in spec.hosts():
        for event in spec.host_events(host):
            assert f"`{event.split(':')[0]}`" in text, (host, event)
