"""Production-readiness gates for detection breadth, evasion, false positives and cost.

Every case comes from tests/_secret_corpus.py, generated at run time. A failure here
means a format that production users rely on regressed, an opt-in leaked into the
defaults, or a benign input started to block.
"""

from __future__ import annotations

import random
import string
import time

import pytest
from _secret_corpus import benign_cases, evasion_cases, pii_cases, secret_cases

from guardtrellis import Action, Guard, PIIScanner, SecretScanner, Stage
from guardtrellis._pii_checksums import _D, _P, card_ok, iban_ok, luhn_ok
from guardtrellis._secret_formats import WEAK_CODES

SECRET_PROFILES = {
    "default": {},
    "stripe": {"stripe_keys": True},
    "connection": {"connection_strings": True},
    "extended_uris": {"extended_uris": True},
    "assignments": {"credential_assignments": True},
}
ALL_SECRET_FLAGS = {
    "connection_strings": True,
    "extended_uris": True,
    "stripe_keys": True,
    "credential_assignments": True,
}
ALL_PII = ["email", "phone", "ssn", "card", "iban", "aadhaar", "pan", "in_mobile"]


def _redacted(scanner_kwargs: dict, text: str) -> str | None:
    kwargs = dict(scanner_kwargs)
    uri = kwargs.get("connection_strings") or kwargs.get("extended_uris")
    scanner = SecretScanner(
        action=Action.BLOCK if uri else Action.REDACT, weak_action=Action.REDACT, **kwargs
    )
    result = Guard(input_scanners=[scanner]).scan(text)
    return result.text if result.action == Action.REDACT else None


# --- Detection breadth -------------------------------------------------------


@pytest.mark.parametrize("case", secret_cases(), ids=lambda c: c.id)
def test_every_secret_format_is_caught_by_its_profile(case):
    scanner = SecretScanner(**SECRET_PROFILES[case.profile])
    check = scanner.scan(case.text, stage=Stage.INPUT)
    weak = all(finding.code in WEAK_CODES for finding in check.findings)
    assert check.action == (Action.WARN if weak else Action.BLOCK), case.id
    covered = [(f.start, f.end) for f in check.findings]
    start = case.text.index(case.secret)
    assert any(s <= start and start + len(case.secret) <= e for s, e in covered), case.id


@pytest.mark.parametrize(
    "case",
    [c for c in secret_cases() if c.profile in ("default", "stripe", "assignments")],
    ids=lambda c: c.id,
)
def test_redaction_never_leaves_the_secret_behind(case):
    text = _redacted(SECRET_PROFILES[case.profile], f"before {case.text} after")
    assert text is not None
    assert case.secret not in text
    assert text.startswith("before ") and text.endswith(" after")


@pytest.mark.parametrize(
    "case", [c for c in secret_cases() if c.profile != "default"], ids=lambda c: c.id
)
def test_opt_in_families_stay_out_of_the_defaults(case):
    assert SecretScanner().scan(case.text, stage=Stage.INPUT).action == Action.ALLOW


# --- Evasion -----------------------------------------------------------------


@pytest.mark.parametrize("case", evasion_cases(), ids=lambda c: c.id)
def test_disguised_secrets_are_caught_by_default(case):
    check = SecretScanner().scan(case.text, stage=Stage.INPUT)
    assert check.action == Action.BLOCK, case.id


@pytest.mark.parametrize("case", evasion_cases(), ids=lambda c: c.id)
def test_disguised_secrets_redact_in_original_offsets(case):
    text = _redacted({}, case.text)
    assert text is not None
    assert case.secret not in text


def test_normalisation_can_be_disabled_for_exact_legacy_behaviour():
    zero_width = next(c for c in evasion_cases() if c.id == "zero_width_github")
    assert SecretScanner(normalize=False).scan(zero_width.text, stage=Stage.INPUT).action == (
        Action.ALLOW
    )


# --- PII ---------------------------------------------------------------------


@pytest.mark.parametrize("case", pii_cases(), ids=lambda c: c.id)
def test_every_pii_format_is_caught_and_redacted(case):
    scanner = PIIScanner(formats=[case.profile])
    result = Guard(input_scanners=[scanner]).scan(case.text)
    assert result.action == Action.REDACT, case.id
    assert case.secret not in (result.text or "")


@pytest.mark.parametrize("case", pii_cases(), ids=lambda c: c.id)
def test_default_pii_formats_are_exactly_the_documented_set(case):
    expected = case.profile in ("email", "phone", "ssn", "card", "iban")
    caught = PIIScanner().scan(case.text, stage=Stage.INPUT).action != Action.ALLOW
    assert caught is expected, case.id


# --- False positives ---------------------------------------------------------


@pytest.mark.parametrize("text", benign_cases())
def test_benign_hard_negatives_pass_every_profile(text):
    assert SecretScanner(**ALL_SECRET_FLAGS).scan(text, stage=Stage.INPUT).action == Action.ALLOW
    assert PIIScanner(formats=ALL_PII).scan(text, stage=Stage.INPUT).action == Action.ALLOW


def test_large_benign_lockfile_does_not_error_in_the_default_profile():
    rng = random.Random(7)
    lines = [
        f'hash = "sha256:{"".join(rng.choice("0123456789abcdef") for _ in range(64))}"'
        for _ in range(6000)
    ]
    text = "\n".join(lines)  # about 450,000 characters
    assert len(text) > 400_000
    assert SecretScanner().scan(text, stage=Stage.INPUT).action == Action.ALLOW


# --- Validator correctness (independent references) --------------------------


def test_verhoeff_tables_match_their_algebraic_definition():
    def compose(a: int, b: int) -> int:
        if a < 5 and b < 5:
            return (a + b) % 5
        if a < 5:
            return 5 + (a + b) % 5
        if b < 5:
            return 5 + (a - b) % 5
        return (a - b) % 5

    perm = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]
    assert _D == tuple(tuple(compose(a, b) for b in range(10)) for a in range(10))
    rows = [list(range(10))]
    for _ in range(7):
        rows.append([perm[d] for d in rows[-1]])
    assert _P == tuple(tuple(row) for row in rows)


def test_luhn_matches_a_reference_implementation():
    rng = random.Random(11)
    for _ in range(2000):
        digits = "".join(rng.choice(string.digits) for _ in range(rng.randint(12, 19)))
        reference = (
            sum(
                int(c) if i % 2 == 0 else sum(divmod(int(c) * 2, 10))
                for i, c in enumerate(reversed(digits))
            )
            % 10
            == 0
        )
        assert luhn_ok(digits) is reference


def test_iban_matches_big_integer_reference():
    rng = random.Random(13)
    for _ in range(500):
        body = "".join(rng.choice(string.digits) for _ in range(18))
        for check in range(100):
            candidate = f"DE{check:02d}{body}"
            moved = candidate[4:] + candidate[:4]
            reference = int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
            assert iban_ok(candidate) is reference


def test_card_validator_rejects_non_issuer_prefixes_and_repeats():
    assert card_ok("4111111111111111")
    assert not card_ok("0000000000000000")
    assert not card_ok("9111111111111119")  # no issuer range starts with 9


# --- Cost ----------------------------------------------------------------------


def test_default_scan_of_100k_characters_stays_within_budget():
    rng = random.Random(5)
    text = "".join(rng.choice(string.ascii_letters + " \n.,=:_-/+") for _ in range(100_000))
    scanner = SecretScanner(**ALL_SECRET_FLAGS)
    scanner.scan(text, stage=Stage.INPUT)
    started = time.perf_counter()
    for _ in range(5):
        scanner.scan(text, stage=Stage.INPUT)
    # Generous for shared CI runners on every OS; local runs are far below this.
    assert (time.perf_counter() - started) / 5 < 0.5
