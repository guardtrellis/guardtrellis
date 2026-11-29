"""Production-readiness gates for detection breadth, evasion, false positives and cost.

Every case comes from tests/_secret_corpus.py, generated at run time. A failure here
means a format that production users rely on regressed, an opt-in leaked into the
defaults, or a benign input started to block.
"""

from __future__ import annotations

import base64
import hashlib
import os
import random
import string
import time
import tomllib
from pathlib import Path

import pytest
from _secret_corpus import (
    benign_cases,
    evasion_cases,
    pii_cases,
    regression_cases,
    secret_cases,
)

from guardtrellis import Action, Guard, InvisibleScanner, PIIScanner, SecretScanner, Stage
from guardtrellis._pii_checksums import _D, _P, card_ok, iban_ok, luhn_ok
from guardtrellis._secret_formats import WEAK_CODES
from guardtrellis.detectors import allowlist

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


def test_normalisation_can_be_disabled():
    zero_width = next(c for c in evasion_cases() if c.id == "zero_width_github")
    assert SecretScanner(normalize=False).scan(zero_width.text, stage=Stage.INPUT).action == (
        Action.ALLOW
    )


# --- Regressions: shapes 0.2.1 already caught --------------------------------


@pytest.mark.parametrize("profile", ["default", "legacy-0.2"])
@pytest.mark.parametrize("case", regression_cases(), ids=lambda c: c.id)
def test_shapes_021_caught_are_still_caught_by_both_profiles(case, profile):
    scanner = SecretScanner(action=Action.REDACT, profile=profile)
    result = Guard(input_scanners=[scanner]).scan(case.text)
    assert result.action == Action.REDACT, case.id
    assert case.secret not in result.require_text()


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


def _lockfiles(rng: random.Random, packages: int) -> str:
    """Realistic lockfile entries: every hash shape the common ecosystems write."""

    def hexdigits(n: int) -> str:
        return "".join(rng.choice("0123456789abcdef") for _ in range(n))

    def b64(n: int) -> str:
        return base64.b64encode(bytes(rng.randrange(256) for _ in range(n))).decode()

    def name() -> str:
        return "".join(rng.choice(string.ascii_lowercase + "-") for _ in range(10)).strip("-")

    entries = []
    for index in range(packages):
        pkg, version = name() or "pkg", f"{rng.randrange(9)}.{rng.randrange(30)}.{index % 50}"
        entries.extend(
            [
                # uv.lock / poetry.lock
                f'[[package]]\nname = "{pkg}"\nversion = "{version}"\n'
                f'sdist = {{ url = "https://files.pythonhosted.org/packages/{hexdigits(2)}/'
                f'{hexdigits(2)}/{hexdigits(60)}/{pkg}-{version}.tar.gz", '
                f'hash = "sha256:{hexdigits(64)}", size = {rng.randrange(10**6)} }}',
                # package-lock.json / pnpm-lock.yaml
                f'"node_modules/{pkg}": {{ "version": "{version}", "resolved": '
                f'"https://registry.npmjs.org/{pkg}/-/{pkg}-{version}.tgz", '
                f'"integrity": "sha512-{b64(64)}" }}',
                f"  /{pkg}@{version}:\n    resolution: {{integrity: sha512-{b64(64)}}}",
                # yarn.lock
                f'"{pkg}@^{version}":\n  resolved "https://registry.yarnpkg.com/{pkg}/-/'
                f'{pkg}-{version}.tgz#{hexdigits(40)}"\n  integrity sha1-{b64(20)}',
                # go.sum
                f"github.com/{pkg}/{pkg} v{version} h1:{b64(32)}",
                f"github.com/{pkg}/{pkg} v{version}/go.mod h1:{b64(32)}",
                # Cargo.lock
                f'[[package]]\nname = "{pkg}"\nchecksum = "{hexdigits(64)}"',
            ]
        )
    return "\n".join(entries)


def test_large_realistic_lockfiles_pass_the_default_guard_untouched():
    text = _lockfiles(random.Random(7), 600)
    assert len(text) > 400_000
    guard = Guard(
        input_scanners=[SecretScanner(), PIIScanner(), InvisibleScanner()], max_chars=len(text)
    )
    result = guard.scan(text)
    assert result.action == Action.ALLOW, [f.code for f in result.findings][:5]
    assert result.findings == ()


def test_realistic_lockfiles_pass_every_opt_in_within_the_engine_chunk_limit():
    text = _lockfiles(random.Random(8), 600)
    limit = 100_000  # connection strings and Stripe keys refuse more (an engine constraint)
    guard = Guard(
        input_scanners=[
            SecretScanner(action=Action.BLOCK, **ALL_SECRET_FLAGS),
            PIIScanner(formats=ALL_PII),
        ],
        max_chars=limit,
    )
    for start in range(0, len(text), limit):
        result = guard.scan(text[start : start + limit])
        assert result.action == Action.ALLOW, [f.code for f in result.findings][:5]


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
#
# The WS1.4b budget (gates/thresholds.toml, [latency] scan_ms_per_100k) is checked by
# test_strict_scan_budget, which takes the best of several runs. Shared CI runners can be
# slow or noisy: set GT_SKIP_STRICT_TIMING=1 to skip that one test (the loose sanity
# bound below still runs), or deselect it with -k "not strict_scan_budget".

_THRESHOLDS = Path(__file__).resolve().parents[2] / "gates" / "thresholds.toml"
_DEFAULT_SCAN_MS_PER_100K = 60.0


def _scan_budget_ms() -> float:
    if not _THRESHOLDS.exists():  # an SDK-only checkout, such as the sdist
        return _DEFAULT_SCAN_MS_PER_100K
    with _THRESHOLDS.open("rb") as handle:
        return float(tomllib.load(handle)["latency"]["scan_ms_per_100k"])


def _cost_text() -> str:
    rng = random.Random(5)
    alphabet = (
        string.ascii_letters + string.digits + " \n.,=:_-/+\"'(){}"
        "\u00e9\u00df\u00f8\u00f1\u4e2d\u6587\u5b57\u65e5\u672c\u8a9e"
        "\u03a9\u03c0\u20ac\u2014\u201c\u201d"
    )
    text = "".join(rng.choice(alphabet) for _ in range(100_000))
    assert not text.isascii()
    return text


def _full_guard(pii_formats: list[str] | None = None) -> Guard:
    # Every secret family, the PII formats a hook would run (the defaults unless given) and
    # invisible characters: the widest scan the decision table's policies call for.
    return Guard(
        input_scanners=[
            SecretScanner(action=Action.BLOCK, **ALL_SECRET_FLAGS),
            PIIScanner(formats=pii_formats),
            InvisibleScanner(),
        ]
    )


def _best_scan_ms(guard: Guard, text: str, runs: int = 7) -> float:
    guard.scan(text)
    best = float("inf")
    for _ in range(runs):
        started = time.perf_counter()
        guard.scan(text)
        best = min(best, time.perf_counter() - started)
    return best * 1000


def test_scan_of_100k_non_ascii_characters_stays_far_from_pathological():
    assert _best_scan_ms(_full_guard(ALL_PII), _cost_text(), runs=3) < 500


@pytest.mark.skipif(
    os.environ.get("GT_SKIP_STRICT_TIMING") == "1",
    reason="GT_SKIP_STRICT_TIMING=1: strict timing skipped on a slow or shared runner",
)
def test_strict_scan_budget():
    budget = _scan_budget_ms()
    elapsed = _best_scan_ms(_full_guard(), _cost_text())
    assert elapsed <= budget, f"{elapsed:.1f} ms for 100,000 characters (budget {budget} ms)"


# --- Documented examples ---------------------------------------------------------


def _jwt_io_example() -> str:
    return (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36P" + "Ok6yJV_adQssw5c"
    )


def test_allowlisted_digests_are_the_examples_they_name():
    stripe_docs = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"
    for value in (_jwt_io_example(), stripe_docs):
        assert hashlib.sha256(value.encode()).hexdigest() in allowlist.SECRET_EXAMPLE_DIGESTS
        assert allowlist.documented_secret(value)
    stripe = SecretScanner(stripe_keys=True)
    assert stripe.scan(f"key={stripe_docs}", stage=Stage.INPUT).action == Action.ALLOW


def test_documented_examples_pass_by_default_but_not_under_legacy():
    aws_id = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    assert SecretScanner().scan(aws_id, stage=Stage.INPUT).action == Action.ALLOW
    assert SecretScanner(profile="legacy-0.2").scan(aws_id, stage=Stage.INPUT).action == (
        Action.BLOCK
    )
    assert SecretScanner().scan("ghp_" + "x" * 36, stage=Stage.INPUT).action == Action.ALLOW
    assert SecretScanner().scan("ghp_" + "A" * 36, stage=Stage.INPUT).action == Action.BLOCK


@pytest.mark.parametrize("number", sorted(allowlist.TEST_CARD_NUMBERS))
def test_published_test_card_numbers_are_not_personal_data(number):
    assert card_ok(number)
    assert PIIScanner().scan(f"card {number}", stage=Stage.INPUT).action == Action.ALLOW


@pytest.mark.parametrize("iban", sorted(allowlist.EXAMPLE_IBANS))
def test_published_example_ibans_are_not_personal_data(iban):
    assert iban_ok(iban)
    assert PIIScanner().scan(f"IBAN {iban}", stage=Stage.INPUT).action == Action.ALLOW


def test_a_key_header_split_from_its_body_by_string_concatenation_is_still_a_key():
    rng = random.Random(15)
    body = "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(64))
    marker = 'const char *k = "-----BEGIN RSA PRIVATE KEY-----"'
    assert SecretScanner().scan(marker + ";", stage=Stage.INPUT).action == Action.ALLOW
    key = marker + '\n    "' + body + '"\n    "' + body[::-1] + '";'
    assert SecretScanner().scan(key, stage=Stage.INPUT).action == Action.BLOCK
