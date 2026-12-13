"""The finding cap: capped findings plus an over_cap marker, inside capped_findings() (WS1.2).

Outside that context the 0.2.1 behaviour (ERROR, finding_limit_exceeded) stays the default
until the frozen 0.2.1 evaluations that record it are pinned to the legacy-0.2 profile.
"""

from __future__ import annotations

import asyncio
import base64
import random
import string

import pytest

from guardtrellis import (
    Action,
    Check,
    Edit,
    Finding,
    Guard,
    InvisibleScanner,
    LiteralScanner,
    PIIScanner,
    SecretScanner,
    Stage,
)
from guardtrellis._secret_formats import COVERAGE_PARTIAL_ENCODED, MAX_ENCODED_CANDIDATES
from guardtrellis.guard import (
    FINDING_LIMIT_EXCEEDED,
    MAX_FINDINGS,
    OVER_CAP,
    capped_findings,
    capped_findings_enabled,
)

EMAILS = " ".join(f"user{index}@example.org" for index in range(MAX_FINDINGS + 4))


def test_default_keeps_the_released_error_past_the_cap():
    assert not capped_findings_enabled()
    result = Guard(input_scanners=[PIIScanner()]).scan(EMAILS)
    assert result.action == Action.ERROR
    assert [item.code for item in result.findings] == [FINDING_LIMIT_EXCEEDED]


@pytest.mark.parametrize(
    "action,expected",
    [(Action.WARN, Action.WARN), (Action.BLOCK, Action.BLOCK), (Action.REDACT, Action.BLOCK)],
)
def test_capped_results_list_the_first_findings_then_one_marker(action, expected):
    with capped_findings():
        check = PIIScanner(action=action).scan(EMAILS, stage=Stage.INPUT)
    assert check.action == expected
    assert len(check.findings) == MAX_FINDINGS + 1
    assert check.findings[-1] == Finding(OVER_CAP)
    listed = check.findings[:-1]
    assert all(item.code == "pii_email" for item in listed)
    assert [item.start for item in listed] == sorted(item.start for item in listed)
    assert listed[0].start == 0
    # A redaction past the cap cannot mask what it did not list, so it carries no edits.
    assert check.edits == ()


def test_exactly_the_cap_is_not_over_it():
    text = " ".join(f"user{index}@example.org" for index in range(MAX_FINDINGS))
    with capped_findings():
        check = PIIScanner().scan(text, stage=Stage.INPUT)
    assert check.action == Action.REDACT and len(check.findings) == MAX_FINDINGS
    assert OVER_CAP not in {item.code for item in check.findings}


def test_guard_accepts_capped_results_and_stops_on_block():
    with capped_findings():
        result = Guard(input_scanners=[SecretScanner(), PIIScanner()]).scan(EMAILS)
    assert result.action == Action.BLOCK and result.text is None
    assert len(result.findings) == MAX_FINDINGS + 1
    assert result.findings[-1].code == OVER_CAP and result.findings[-1].scanner == "pii"


def test_a_capped_warning_still_delivers_the_text():
    text = "\u200b" * (MAX_FINDINGS + 1)
    with capped_findings():
        result = Guard(input_scanners=[InvisibleScanner()]).scan(text)
    assert result.action == Action.WARN and result.require_text() == text
    assert result.findings[-1].code == OVER_CAP


def test_secret_and_literal_scanners_cap_the_same_way():
    token = "ghp_" + "D" * 36
    with capped_findings():
        secrets = SecretScanner().scan(" ".join([token] * 300), stage=Stage.INPUT)
        literals = LiteralScanner(["x"]).scan("x" * 300, stage=Stage.INPUT)
    for check in (secrets, literals):
        assert check.action == Action.BLOCK
        assert len(check.findings) == MAX_FINDINGS + 1 and check.findings[-1].code == OVER_CAP


def _tokens(count: int) -> str:
    rng = random.Random(count)
    alphabet = string.ascii_letters + string.digits
    return " ".join("ghp_" + "".join(rng.choice(alphabet) for _ in range(36)) for _ in range(count))


def _decoys() -> str:
    """More encoded runs that decode to text than the encoded pass reads: it stops early
    and notes coverage_partial_encoded."""
    rng = random.Random(9)
    return "\n".join(
        "note: " + base64.b64encode(f"release notes {rng.random()}".encode()).decode()
        for _ in range(MAX_ENCODED_CANDIDATES + 5)
    )


def test_past_the_cap_partial_coverage_takes_the_last_listed_slot():
    # PR 148 acceptance, A09: the scanner reads on past the cap, so the encoded pass still
    # notes that it stopped early, and the note takes a listed finding's place.
    text = _decoys() + "\n" + _tokens(MAX_FINDINGS + 1)
    with capped_findings():
        check = SecretScanner().scan(text, stage=Stage.INPUT)
        result = Guard(input_scanners=[SecretScanner()]).scan(text)
    assert check.action == Action.BLOCK and len(check.findings) == MAX_FINDINGS + 1
    assert check.findings[-2:] == (Finding(COVERAGE_PARTIAL_ENCODED), Finding(OVER_CAP))
    assert all(item.start is not None for item in check.findings[:-2])
    # Guard accepts it as a capped result: MAX_FINDINGS findings, then the marker.
    assert result.action == Action.BLOCK
    assert [item.code for item in result.findings[-2:]] == [COVERAGE_PARTIAL_ENCODED, OVER_CAP]


@pytest.mark.parametrize("count", [MAX_FINDINGS - 1, MAX_FINDINGS, MAX_FINDINGS + 1])
def test_the_legacy_sdk_keeps_its_behaviour_around_the_cap(count):
    # PR 148 acceptance, A12: Guard outside capped_findings() is the 0.2.1 SDK. Within the
    # cap each token is masked on its own; past it the result is still the released error.
    text = _tokens(count)
    result = Guard(output_scanners=[SecretScanner(action=Action.REDACT)]).scan(
        text, stage=Stage.OUTPUT
    )
    if count > MAX_FINDINGS:
        assert result.action == Action.ERROR and result.text is None
        assert [item.code for item in result.findings] == [FINDING_LIMIT_EXCEEDED]
    else:
        assert result.action == Action.REDACT
        assert result.require_text() == " ".join(["[SECRET]"] * count)


def test_the_context_is_scoped_and_reaches_async_scanner_threads():
    with capped_findings():
        assert capped_findings_enabled()
        with capped_findings(False):
            assert not capped_findings_enabled()
        result = asyncio.run(Guard(input_scanners=[PIIScanner()]).ascan(EMAILS))
    assert not capped_findings_enabled()
    assert result.action == Action.BLOCK and result.findings[-1].code == OVER_CAP
    with pytest.raises(ValueError):
        with capped_findings(1):  # type: ignore[arg-type]
            pass


class Custom:
    name = "custom"

    def __init__(self, check: Check):
        self.check = check

    def scan(self, text: str, *, stage: Stage) -> Check:
        return self.check


def findings(count: int) -> tuple[Finding, ...]:
    return tuple(Finding("custom_hit", index, index + 1) for index in range(count))


def test_custom_scanners_may_return_a_capped_result_only_when_capping_is_on():
    check = Check(Action.BLOCK, (*findings(MAX_FINDINGS), Finding(OVER_CAP)))
    with capped_findings():
        result = Guard(input_scanners=[Custom(check)]).scan("x" * 300)
    assert result.action == Action.BLOCK and len(result.findings) == MAX_FINDINGS + 1
    # Outside the switch Guard is exactly 0.2.1: 257 findings are a scanner error.
    legacy = Guard(input_scanners=[Custom(check)]).scan("x" * 300)
    assert legacy.action == Action.ERROR
    assert [item.code for item in legacy.findings] == ["scanner_error"]


@pytest.mark.parametrize(
    "check",
    [
        # Too many findings without a marker, or with a marker that has a span.
        Check(Action.BLOCK, findings(MAX_FINDINGS + 1)),
        Check(Action.BLOCK, (*findings(MAX_FINDINGS), Finding(OVER_CAP, 0, 1))),
        Check(Action.BLOCK, (*findings(MAX_FINDINGS + 1), Finding(OVER_CAP))),
        # A capped redaction would leak whatever it did not list.
        Check(
            Action.REDACT,
            (*findings(MAX_FINDINGS), Finding(OVER_CAP)),
            tuple(Edit(index, index + 1) for index in range(MAX_FINDINGS)),
        ),
    ],
)
def test_malformed_capped_results_are_scanner_errors(check):
    with capped_findings():
        result = Guard(input_scanners=[Custom(check)]).scan("x" * 300)
    assert result.action == Action.ERROR
    assert [item.code for item in result.findings] == ["scanner_error"]
