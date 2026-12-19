"""The engine's masking rule and its reporting rule past the finding cap, called directly
and through ``decide``: overlapping spans merge under their most sensitive class's
placeholder, invisible characters alone are removed, adjacent spans stay apart; past the
cap the first findings are listed and every scan error's first finding is always kept."""

from __future__ import annotations

import pytest

from guardtrellis import engine
from guardtrellis.models import Finding

TEXT = "0123456789"


@pytest.mark.parametrize(
    ("spans", "masked"),
    [
        ([], TEXT),
        ([(1, 3, 3)], "0[SECRET]3456789"),
        ([(1, 3, 2)], "0[PII]3456789"),
        ([(1, 3, 1)], "0[REDACTED]3456789"),
        ([(1, 3, 0)], "03456789"),  # invisible characters alone are removed
        ([(0, 10, 3)], "[SECRET]"),
        ([(1, 3, 2), (5, 7, 3)], "0[PII]34[SECRET]789"),
        ([(1, 4, 2), (3, 6, 3)], "0[SECRET]6789"),  # overlap: one span, the most sensitive
        ([(1, 6, 3), (2, 3, 0)], "0[SECRET]6789"),  # contained: the outer span's end holds
        ([(1, 3, 0), (2, 5, 2)], "0[PII]56789"),  # invisible inside PII is masked with it
        ([(1, 3, 3), (3, 5, 2)], "0[SECRET][PII]56789"),  # adjacent spans stay apart
        ([(1, 9, 1), (2, 3, 3), (4, 5, 2)], "0[SECRET]9"),
    ],
)
def test_masking_merges_overlaps_under_the_most_sensitive_placeholder(spans, masked):
    assert engine._mask(TEXT, spans) == masked


def _rows(spec: list[tuple[str, str]]) -> list[tuple[Finding, str, str]]:
    return [(Finding(code, start=i, end=i + 1), cls, "block") for i, (code, cls) in enumerate(spec)]


def test_past_the_cap_the_first_findings_are_kept_in_order():
    rows = _rows([(f"pii_{i}", "pii") for i in range(6)])
    assert [f.code for f in engine._first(rows, 3)] == ["pii_0", "pii_1", "pii_2"]
    assert [f.code for f in engine._first(rows, 10)] == [f"pii_{i}" for i in range(6)]
    assert engine._first(rows, 0) == []


def test_past_the_cap_each_scan_errors_first_finding_is_kept_however_late():
    rows = _rows(
        [
            ("pii_email", "pii"),
            ("pii_phone", "pii"),
            ("pii_ssn", "pii"),
            ("scanner_error", "scan_error"),
            ("scanner_error", "scan_error"),
            ("scan_budget_exceeded", "scan_error"),
        ]
    )
    assert [f.code for f in engine._first(rows, 2)] == [
        "scanner_error",
        "scan_budget_exceeded",
    ]
    assert [f.code for f in engine._first(rows, 3)] == [
        "pii_email",
        "scanner_error",
        "scan_budget_exceeded",
    ]
    assert [f.code for f in engine._first(rows, 5)] == [
        "pii_email",
        "pii_phone",
        "pii_ssn",
        "scanner_error",
        "scan_budget_exceeded",
    ]


TOKEN = "ghp_" + "Ab3" * 12


@pytest.mark.parametrize(
    ("kind", "action", "text", "masked"),
    [
        ("tool_output", "redact", f"a {TOKEN} b", "a [SECRET] b"),
        ("tool_args", "block", f"a {TOKEN} b", "a [SECRET] b"),
        ("prompt", "block", f"x {TOKEN}.", "x [SECRET]."),
    ],
)
def test_decide_delivers_the_masked_text_only_when_it_redacts(kind, action, text, masked):
    decision = engine.decide(text, policy="agent-default", kind=kind)
    assert decision.masked == masked
    assert decision.action.value == action
    assert decision.text == (masked if action == "redact" else None)


@pytest.mark.parametrize(("kind", "action"), [("prompt", "warn"), ("tool_output", "allow")])
def test_an_allowed_or_warned_text_is_delivered_unchanged(kind, action):
    text = "mail bob.jones@example.org now"
    decision = engine.decide(text, policy="agent-default", kind=kind)
    assert decision.action.value == action
    assert decision.text == text and decision.masked == text
