"""Property tests for chunked, normalised scanning (WS1.2).

A secret placed at any offset across a chunk edge, with or without invisible characters
inserted into it or around it, is found exactly once with its exact original span; the
redacted text never contains it; every span is valid. Small windows (CHUNK, OVERLAP) make
each example cross several edges. The seed and the minimum example count come from
gates/thresholds.toml ([property_tests]).
"""

from __future__ import annotations

import re
import string
import tomllib
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, seed, settings
from hypothesis import strategies as st

from guardtrellis import Action, Check, Finding, Stage
from guardtrellis.detectors.allowlist import key_marker
from guardtrellis.engine import Detector, _decide, _find
from guardtrellis.models import Decision

THRESHOLDS = Path(__file__).resolve().parents[2] / "gates" / "thresholds.toml"
_GATE = (
    tomllib.loads(THRESHOLDS.read_text(encoding="utf-8"))["property_tests"]
    if THRESHOLDS.is_file()
    else {"seed": 20261129, "min_examples": 1000}
)
SEED: int = _GATE["seed"]
EXAMPLES: int = _GATE["min_examples"]

UNREAD = "scan_budget_exceeded"
CHUNK, OVERLAP = 160, 96  # half the overlap (48) exceeds every inline secret used here
INVISIBLES = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202e\u2066\U000e0041\x00\x7f"
# Characters the view folds: ligature fi, SQUARE AM ("a.m."), PARENTHESIZED ONE ("(1)"),
# fullwidth A and NBSP. In the filler they shift every later view position, so spans after
# them are only right if expansions map back exactly.
FOLDING = "\ufb01\u33c2\u2474\uff21\u00a0"
FILLER = "abcdefgh ijk.,;\n"
ALNUM = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + string.digits

PROPERTY = settings(
    max_examples=EXAMPLES,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)


def classify(code: str) -> str:
    if code == "invisible_control":
        return "invisible"
    return (
        "secret"
        if code.startswith("secret_")
        else "pii"
        if code.startswith("pii_")
        else ("scan_error")
    )


def run(text: str, policy: str = "agent-default") -> Decision:
    # The private path: decide() always uses CHUNK_CHARS and OVERLAP_CHARS.
    return _decide(
        text,
        policy=policy,
        kind="tool_output",
        classify=classify,
        chunk_chars=CHUNK,
        overlap_chars=OVERLAP,
    )


def strip_invisible(text: str) -> str:
    return "".join(char for char in text if char not in INVISIBLES)


def disguise(secret: str, insertions: list[tuple[int, str]]) -> str:
    """Insert invisible characters strictly inside ``secret`` (never before or after it)."""
    chars = list(secret)
    for position, invisible in sorted(insertions, reverse=True):
        chars.insert(1 + position % (len(secret) - 1), invisible)
    return "".join(chars)


PEM_HEADER = "-----BEGIN PRIVATE KEY-----"


def pem_block(lines: list[str]) -> str:
    return PEM_HEADER + "\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----"


def holds_a_key(block: str) -> bool:
    """False for a block whose body the product reads as a placeholder marker by design
    (a line of "xxxxxxxx", "XXXX" or "REDACTED" and no long run of key material).
    Hypothesis mixes string literals from the package's source into generated text, so
    such bodies do come up; they are not keys, and this test is about keys."""
    return not key_marker(block, len(PEM_HEADER), len(block))


INLINE = st.one_of(
    st.text(ALNUM, min_size=36, max_size=36).map(
        lambda body: ("secret_github_classic", "ghp_" + body)
    ),
    st.text(UPPER, min_size=16, max_size=16).map(
        lambda body: ("secret_aws_access_key_id", "AKIA" + body)
    ),
)
SECRETS = st.one_of(
    INLINE,
    st.lists(st.text(ALNUM, min_size=1, max_size=64), min_size=1, max_size=8)
    .map(lambda lines: ("secret_private_key", pem_block(lines)))
    .filter(lambda secret: holds_a_key(secret[1])),
)


def filler(size: int, invisible: list[tuple[int, str]]) -> str:
    base = (FILLER * (size // len(FILLER) + 1))[:size]
    chars = list(base)
    for position, char in sorted(invisible, reverse=True):
        chars.insert(position % (len(chars) + 1), char)
    return "".join(chars)


INSERTS = st.lists(
    st.tuples(st.integers(0, 10_000), st.sampled_from(INVISIBLES)), min_size=0, max_size=4
)
AROUND = st.lists(
    st.tuples(st.integers(0, 10_000), st.sampled_from(INVISIBLES + FOLDING)),
    min_size=0,
    max_size=6,
)
PEM_DISGUISE = st.tuples(st.booleans(), st.sampled_from(["", *INVISIBLES]))


def disguise_pem(block: str, fullwidth: bool, invisible: str) -> str:
    """Fullwidth hyphens (which fold to "-") and an invisible character inside the header's
    and footer's labels: the block is then a key only in the normalised view."""
    if fullwidth:
        block = block.replace("-----", "\uff0d" * 5)
    if invisible:
        block = block.replace("BEGIN PRIVATE", "BEGIN PRI" + invisible + "VATE", 1)
        block = block.replace("END PRIVATE", "END PRIV" + invisible + "ATE", 1)
    return block


def check_spans(text: str, decision: Decision) -> None:
    placed = [item for item in decision.findings if item.start is not None]
    for item in placed:
        assert item.end is not None and 0 <= item.start < item.end <= len(text)
    assert [(item.start, item.end) for item in placed] == sorted(
        (item.start, item.end) for item in placed
    )


@seed(SEED)
@PROPERTY
@given(
    secret=SECRETS,
    left=st.integers(0, 3 * CHUNK),
    right=st.integers(0, CHUNK),
    inside=INSERTS,
    around=AROUND,
    pem=PEM_DISGUISE,
)
def test_a_secret_at_any_offset_is_found_once_and_never_leaks(
    secret, left, right, inside, around, pem
):
    code, value = secret
    if code == "secret_private_key":
        disguised = disguise_pem(value, *pem)
    else:
        disguised = disguise(value, inside)
    prefix = filler(left, around) + " "
    text = prefix + disguised + " " + filler(right, around)
    decision = run(text)

    hits = [item for item in decision.findings if item.code == code]
    assert [(item.start, item.end) for item in hits] == [
        (len(prefix), len(prefix) + len(disguised))
    ]
    assert decision.text is not None
    assert value not in strip_invisible(decision.text) and disguised not in decision.text
    check_spans(text, decision)


@seed(SEED)
@PROPERTY
@given(
    secret=INLINE,
    left=st.integers(0, 3 * CHUNK),
    right=st.integers(0, CHUNK),
    inside=INSERTS,
    around=AROUND,
    glued=st.sampled_from(["left", "right", "both"]),
)
def test_a_word_character_against_a_token_never_lets_a_window_edge_make_one(
    secret, left, right, inside, around, glued
):
    # Not a token in the whole text, so no window edge (with no context beyond it) may
    # make one of it.
    code, value = secret
    disguised = disguise(value, inside)
    before = "x" if glued in ("left", "both") else " "
    after = "x " if glued in ("right", "both") else " "
    text = filler(left, around) + before + disguised + after + filler(right, around)
    decision = run(text)
    assert [item for item in decision.findings if item.code == code] == []
    check_spans(text, decision)


@seed(SEED)
@PROPERTY
@given(
    parts=st.lists(st.tuples(SECRETS, st.integers(0, CHUNK), INSERTS), min_size=1, max_size=4),
    emails=st.lists(st.from_regex(r"[a-z]{1,8}@[a-z]{1,8}\.org", fullmatch=True), max_size=3),
)
def test_several_secrets_and_pii_are_all_masked(parts, emails):
    pieces, values = [], []
    for (code, value), gap, inside in parts:
        disguised = disguise(value, inside) if code != "secret_private_key" else value
        pieces += [filler(gap, []), disguised]
        values.append(value)
    pieces += emails
    text = " ".join(pieces)
    decision = run(text, policy="privacy")

    assert decision.text is not None
    visible = strip_invisible(decision.text)
    for value in values + emails:
        assert value not in visible
    check_spans(text, decision)


def test_every_offset_across_every_chunk_edge():
    secrets = [
        ("secret_github_classic", "ghp_" + (ALNUM * 2)[5:41]),
        ("secret_aws_access_key_id", "AKIA" + UPPER[3:19]),
    ]
    size = 3 * CHUNK
    for code, value in secrets:
        for disguised in (value, disguise(value, [(4, "\u200b"), (11, "\ufeff")])):
            for offset in range(1, size - len(disguised)):
                text = filler(offset - 1, []) + " " + disguised + " "
                text += filler(size - len(text), [])
                hits = [item for item in run(text).findings if item.code == code]
                assert [(item.start, item.end) for item in hits] == [
                    (offset, offset + len(disguised))
                ], (code, offset, disguised != value)
                # A word character against it on either side: not a token in the whole
                # text, so no window edge may make one of it.
                start, end = offset - 1, offset + len(disguised) + 1
                for before, after in (("x", " "), (" ", "x"), ("x", "x")):
                    glued = text[:start] + before + disguised + after + text[end:]
                    found = [item for item in run(glued).findings if item.code == code]
                    assert not found, (code, offset, before, after)


TINY = re.compile(r"(?<![aX])a{1,3}X(?![aX])")


class Tiny:
    """Matches of at most four characters, so any overlap of five or more holds them."""

    name = "tiny"

    def scan(self, text: str, *, stage: Stage) -> Check:
        found = tuple(
            Finding("secret_github_classic", match.start(), match.end())
            for match in TINY.finditer(text)
        )
        return Check(Action.BLOCK, found) if found else Check()


@seed(SEED)
@PROPERTY
@given(
    text=st.text("aX .", max_size=60),
    scan=st.integers(1, 70),
    chunk=st.integers(8, 20),
    data=st.data(),
)
def test_every_match_is_reported_exactly_or_lies_in_the_unread_part(text, scan, chunk, data):
    overlap = data.draw(st.integers(5, chunk - 1))
    detectors = [Detector("tiny", frozenset({"secret"}), Tiny, normalized=False)]
    found = _find(text, detectors, chunk_chars=chunk, overlap_chars=overlap, scan_chars=scan)
    spans = {
        (hit.finding.start, hit.finding.end)
        for hit in found.hits
        if hit.finding.code == "secret_github_classic"
    }
    unread = [hit.finding.start for hit in found.hits if hit.finding.code == UNREAD]
    expected = {(match.start(), match.end()) for match in TINY.finditer(text)}
    assert spans <= expected
    for start, _ in expected - spans:
        assert unread and unread[0] is not None and start >= unread[0], (start, unread)
    if scan >= len(text):
        assert spans == expected and not unread


@pytest.mark.parametrize(
    ("lines", "left"),
    [
        (["0"] * 7, 118),  # the key fits inside one window
        (["0", "0", "0", "0", "0" * 16, "0" * 23, "0" * 28], 54),  # longer than the overlap
    ],
)
@pytest.mark.parametrize("invisible", ["", "​"])
def test_a_disguised_key_scanned_by_internal_normalisation_keeps_its_exact_span(
    lines, left, invisible
):
    # Found by the merge of WS1.1 and WS1.2: scanners that normalise internally also find a
    # fullwidth-hyphen key in the raw pass, where the ASCII footer search cannot see its
    # footer. The view pass owns such keys, so the span stays the key's own.
    disguised = disguise_pem(pem_block(lines), True, invisible)
    prefix = filler(left, []) + " "
    text = prefix + disguised + " "
    hits = [item for item in run(text).findings if item.code == "secret_private_key"]
    assert [(item.start, item.end) for item in hits] == [
        (len(prefix), len(prefix) + len(disguised))
    ]
