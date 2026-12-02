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

import pytest
from _secret_corpus import (
    benign_cases,
    evasion_cases,
    pii_cases,
    regression_cases,
    secret_cases,
)

from evaluation.readiness_v2 import corpus
from guardtrellis import Action, Guard, InvisibleScanner, PIIScanner, SecretScanner, Stage
from guardtrellis._pii_checksums import _D, _P, card_ok, iban_ok, luhn_ok
from guardtrellis._secret_formats import WEAK_CODES, normalized_view
from guardtrellis.detectors import allowlist
from guardtrellis.scanners import shared_views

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
# The WS1.4b budget (gates/thresholds.toml, [latency] scan_ms_per_100k, 60 ms) is #8's
# gate, not a test here; evaluation/readiness_v2/run.py records the absolute cost
# (details.scan_cost). The guard below does not depend on the machine: it times the
# full scan against a normalize=False scan of the same text, interleaved in one
# process, best of 9 each, and bounds the ratio; a noisy spell gets up to two more
# attempts, which a real regression fails as well. An absolute bound catches only a
# catastrophic regression. GT_SKIP_STRICT_TIMING=1 skips it on a runner too noisy even
# for that.

_cost_text = corpus.cost_text


ALL_PII_LIST = list(ALL_PII)
# The cost of the normalised view (built by the secret and PII scanners each) and the
# encoded pass, as a ratio to a raw scan. Measured, best of 3 attempts, 20 times per
# Python on one machine: 3.12 2.46-2.81, 3.13 2.01-2.16, 3.14 2.48-2.52. A single
# attempt reached 3.15 in a noisy spell.
MAX_VIEW_COST_RATIO = 3.5
CATASTROPHIC_MS_PER_100K = 300.0


def _full_guard(pii_formats: list[str] | None = None, *, normalize: bool = True) -> Guard:
    # Every secret family, every PII format and invisible characters: the widest scan.
    return Guard(
        input_scanners=[
            SecretScanner(action=Action.BLOCK, normalize=normalize, **ALL_SECRET_FLAGS),
            PIIScanner(formats=pii_formats or ALL_PII_LIST, normalize=normalize),
            InvisibleScanner(),
        ]
    )


def test_cost_text_reaches_the_normalised_view():
    text = _cost_text()
    assert len(text) == 100_000 and not text.isascii()
    assert any(char in text for char in "\\%&")
    view = normalized_view(text)
    assert view.text != text
    assert len(view.text) < len(text)  # escapes decoded, and so shorter


def _best_scan_ms(guards: list[Guard], text: str, runs: int = 9) -> list[float]:
    """Best of runs for each guard, the guards taking turns so noise hits them alike."""
    for guard in guards:
        guard.scan(text)
    best = [float("inf")] * len(guards)
    for _ in range(runs):
        for index, guard in enumerate(guards):
            started = time.perf_counter()
            guard.scan(text)
            best[index] = min(best[index], time.perf_counter() - started)
    return [seconds * 1000 for seconds in best]


@pytest.mark.skipif(
    os.environ.get("GT_SKIP_STRICT_TIMING") == "1",
    reason="GT_SKIP_STRICT_TIMING=1: timing skipped on a slow or shared runner",
)
def test_scan_cost_regression_guard():
    text = _cost_text()
    guards = [_full_guard(), _full_guard(normalize=False)]
    attempts = []
    for _ in range(3):
        full, raw = _best_scan_ms(guards, text)
        attempts.append((full / raw, full, raw))
        if full / raw <= MAX_VIEW_COST_RATIO:
            break
    ratio, full, raw = min(attempts)
    per_100k = min(attempt[1] for attempt in attempts) * 100_000 / len(text)
    print(f"scan cost: {per_100k:.1f} ms per 100k, {ratio:.2f}x a normalize=False scan")
    assert ratio <= MAX_VIEW_COST_RATIO, (
        f"the normalised view and encoded pass cost {ratio:.2f}x a raw scan "
        f"({full:.1f} ms against {raw:.1f} ms; bound {MAX_VIEW_COST_RATIO}x)"
    )
    assert per_100k <= CATASTROPHIC_MS_PER_100K, f"{per_100k:.1f} ms per 100,000 characters"


def test_secret_and_pii_scanners_share_one_view_per_scan(monkeypatch):
    from guardtrellis import _secret_formats

    built = []
    original = _secret_formats.normalized_view

    def counting(text):
        built.append(len(text))
        return original(text)

    monkeypatch.setattr(_secret_formats, "normalized_view", counting)
    text = "to: mira" + chr(0x5C) + "u0040corp.io and " + chr(0xA0) + "more " + "x" * 50
    guard = Guard(input_scanners=[SecretScanner(), PIIScanner()])
    # Inside a shared_views() block the two scanners build one view between them...
    with shared_views():
        assert guard.scan(text).action == Action.REDACT
        assert built == [len(text)]
        assert _secret_formats._SHARED.get()
    # ...and the block keeps nothing once it ends.
    assert _secret_formats._SHARED.get() is None
    # Outside a block each scan builds its own and keeps none (see the next test).
    built.clear()
    assert guard.scan(text).action == Action.REDACT
    assert built == [len(text), len(text)]


def test_a_shared_views_block_reaches_a_guards_worker_threads(monkeypatch):
    import asyncio

    from guardtrellis import _secret_formats

    built = []
    original = _secret_formats.normalized_view

    def counting(text):
        built.append(len(text))
        return original(text)

    monkeypatch.setattr(_secret_formats, "normalized_view", counting)
    text = "to: mira" + chr(0x5C) + "u0040corp.io and " + chr(0xA0) + "more"
    guard = Guard(input_scanners=[SecretScanner(), PIIScanner()])

    async def scan():
        with shared_views():
            return await guard.ascan(text)

    assert asyncio.run(scan()).action == Action.REDACT
    assert built == [len(text)]


def _scan_everywhere(guard, text):
    assert guard.scan(text).action == Action.REDACT
    assert guard.scan(text, stage=Stage.OUTPUT).action == Action.REDACT
    SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT)
    PIIScanner().scan(text, stage=Stage.INPUT)


def test_no_reference_to_the_scanned_text_outlives_the_scan():
    # Re-review of #15: a cached view kept the last scanned text, secrets included, alive.
    import gc
    import sys

    from guardtrellis._secret_formats import View

    marker = "kept" + "".join(map(str, range(12)))
    text = "to: mira" + chr(0x5C) + "u0040corp.io and " + chr(0xA0) + "token " + marker
    guard = Guard(
        input_scanners=[SecretScanner(), PIIScanner(), InvisibleScanner()],
        output_scanners=[SecretScanner(), PIIScanner()],
    )
    before = sys.getrefcount(text)
    _scan_everywhere(guard, text)
    gc.collect()
    assert sys.getrefcount(text) == before
    holders = [ref for ref in gc.get_referrers(text) if ref is not sys._getframe()]
    assert holders == []
    assert not [obj for obj in gc.get_objects() if isinstance(obj, View) and marker in obj.text]


def test_the_view_map_tiles_the_view_and_the_original_in_order():
    # The view is built in one lean pass (each scanner now builds its own); its map must
    # still cover every view offset, in order, with one-to-one segments of equal length.
    bs = chr(0x5C)
    atoms = [*"ab=:@. ", bs + bs, bs + "u0041", bs + "u200b", bs + "U00110000", "%41", "&#65;"]
    atoms += ["\x1b[31m", "\x00", chr(0xA0), chr(0x2026), chr(0xFF21), chr(0xFB01), chr(0x200B)]
    atoms += [chr(0x301), chr(0xE0041), chr(0xE9), chr(0x4E2D), bs, "%", "&#"]
    rng = random.Random(11)
    for _ in range(2_000):
        text = "".join(rng.choice(atoms) for _ in range(rng.randrange(1, 30)))
        view = normalized_view(text)
        starts = list(view.view_starts)
        if not view.text:
            continue
        assert starts[0] == 0 and starts == sorted(set(starts))
        ends = [*starts[1:], len(view.text)]
        previous_end = 0
        for index, (first, last) in enumerate(zip(starts, ends, strict=True)):
            original = (view.original_starts[index], view.original_ends[index])
            assert previous_end <= original[0] < original[1] <= len(text)
            if view.identity[index]:
                assert last - first == original[1] - original[0]
            previous_end = original[1]
            assert view.span(first, last) == original


def test_the_view_of_a_large_folding_input_stays_small():
    import tracemalloc

    text = "".join(chr(0xE0000 + ord(c)) for c in "abcdefghij" * 20_000)  # 200k tag chars
    tracemalloc.start()
    try:
        SecretScanner().scan(text, stage=Stage.INPUT)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 20_000_000, f"{peak / 1e6:.0f} MB"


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
