"""Int fix 3 review 2 (for WS1.1): a token that invisible characters glue to its neighbours.

A key with an invisible character inside it is split in the text, and in the normalised
view (invisible characters removed) it runs straight into the word after a second
invisible character, so neither pass saw an end boundary, and redaction, which removes the
invisible characters, handed the model the key glued to that word. The engine now also
tries the view's removals inside a token run as the token's ends (``engine._glued``).
Every self-delimiting format of the readiness corpus is checked here, glued after, before
and after, and with an invisible character inside.
"""

from __future__ import annotations

import random
import string

import pytest
from _secret_corpus import secret_cases

from guardtrellis import engine
from guardtrellis.models import DecisionAction

WORD_JOINER, ZWNJ, ZWSP = "⁠", "‌", "​"
# Formats the default detectors find (the opt-in profiles are outside the engine's defaults).
CASES = [case for case in secret_cases() if case.profile in ("default", "stripe", "connection")]
SHAPES = ["inside+after", "before+inside+after", "before+after", "inside+before"]


def _glue(value: str, shape: str, at: int) -> str:
    inside = value[:at] + WORD_JOINER + value[at:] if "inside" in shape else value
    before = "more" + ZWNJ if "before" in shape else ""
    after = ZWNJ + "more" if "after" in shape else " "
    return before + inside + after


def _leaked(value: str, out: str) -> bool:
    clean = out.replace(WORD_JOINER, "").replace(ZWNJ, "").replace(ZWSP, "")
    tail = value[-12:]
    return value in clean or tail in clean


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize(
    "case", [c for c in CASES if "\n" not in c.secret and " " not in c.secret], ids=lambda c: c.id
)
def test_a_glued_token_is_found_and_never_handed_on(case, shape):
    for at in (10, len(case.secret) // 2):
        text = case.text.replace(case.secret, _glue(case.secret, shape, at)) + " tail"
        decision = engine.decide(text, policy="privacy", kind="tool_output")
        assert decision.action in (DecisionAction.REDACT, DecisionAction.BLOCK), (case.id, shape)
        assert not _leaked(case.secret, decision.text or ""), (case.id, shape, at)


def test_the_reviewers_example():
    key = "AIza" + "".join(random.SystemRandom().choice(string.ascii_letters) for _ in range(35))
    text = f"x {key[:12]}{WORD_JOINER}{key[12:]}{ZWNJ}more y"
    decision = engine.decide(text, policy="agent-default", host="claude-code", event="PostToolUse")
    assert decision.counts().get("secret_google_api_key") == 1
    assert decision.text == "x [SECRET]more y"


def test_words_with_soft_hyphens_are_not_tokens():
    text = "Donau­dampf­schiff­fahrts­gesellschafts­kapitän sagt hallo"
    decision = engine.decide(text, policy="agent-default", host="claude-code", event="PostToolUse")
    assert set(decision.counts()) == {"invisible_control"}
    assert decision.text == text.replace("­", "")


def test_too_many_glued_candidates_fail_closed_and_audit_only_warns():
    # Every token start among invisible characters: past the candidates' budget the text
    # is not fully checked, a scan error (blocking policies block, audit warns).
    unit = "AIza" + ("b" + ZWSP) * 40 + " "
    text = unit * (engine.MAX_SCAN_CHARS // (len(unit) * 4))
    decision = engine.decide(text, policy="agent-default", host="claude-code", event="PostToolUse")
    assert decision.action == DecisionAction.BLOCK and "scan_budget_exceeded" in decision.counts()
    decision = engine.decide(text, policy="audit", host="claude-code", event="PostToolUse")
    assert decision.action == DecisionAction.WARN


@pytest.mark.parametrize("inside", ["\x0b", "\x0c", "\x85", ZWSP])
@pytest.mark.parametrize(
    "case", [c for c in CASES if c.id in ("postgres_uri", "mongodb_srv")], ids=lambda c: c.id
)
def test_review3_n1a_a_connection_string_glued_before_with_a_break_inside(case, inside):
    secret = case.secret
    middle = len(secret) // 2
    text = case.text.replace(secret, "more" + ZWSP + secret[:middle] + inside + secret[middle:])
    decision = engine.decide(text, policy="agent-default", kind="tool_output")
    out = (decision.text or "").replace(inside, "").replace(ZWSP, "")
    assert secret not in out and secret[middle:] not in out


@pytest.mark.parametrize("length", [600, 1200, 4000])
def test_review3_n1b_a_long_token_glued_before(length):
    import base64
    import json

    rng = random.SystemRandom()
    head = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps({"sub": "x" * length}).encode()).decode().rstrip("=")
    jwt = f"{head}.{body}." + "".join(rng.choice(string.ascii_letters) for _ in range(43))
    for text in (
        f"x more{ZWSP}{jwt[:20]}{ZWSP}{jwt[20:]} y",
        f"x {jwt[:-5]}{ZWSP}{jwt[-5:]}{ZWSP}more y",
    ):
        decision = engine.decide(text, policy="agent-default", kind="tool_output")
        assert jwt[-30:] not in (decision.text or "").replace(ZWSP, "")


def test_review3_n2_ordinary_right_to_left_data_is_redacted_not_withheld():
    # A Hebrew product list with direction-isolated codes: "SKU" is not a Twilio "SK" key,
    # and the list never reaches the candidates' budget.
    rng = random.Random(2)

    def sku() -> str:
        return "SKU-" + "-".join(
            "".join(rng.choice("0123456789") for _ in range(4)) for _ in range(3)
        )

    rows = [
        f"\u05de\u05d5\u05e6\u05e8 {i}: \u200e{sku()}\u200e \u200e{rng.randint(10, 999)}.00\u200e"
        for i in range(12_000)
    ]
    text = "\n".join(rows)
    decision = engine.decide(text, policy="agent-default", kind="tool_output")
    assert decision.action == DecisionAction.REDACT
    assert set(decision.counts()) <= {"invisible_control", "over_cap"}
    assert decision.text == text.replace("\u200e", "")
