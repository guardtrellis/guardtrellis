"""Property tests for chunked, normalised scanning (WS1.2).

A secret placed at any offset across a chunk edge, with or without invisible characters
inserted into it or around it, is found exactly once with its exact original span; the
redacted text never contains it; every span is valid. Small windows (CHUNK, OVERLAP) make
each example cross several edges. The seed and the minimum example count come from
gates/thresholds.toml ([property_tests]).
"""

from __future__ import annotations

import string
import tomllib
from pathlib import Path

from hypothesis import HealthCheck, given, seed, settings
from hypothesis import strategies as st

from guardtrellis.engine import _decide
from guardtrellis.models import Decision

THRESHOLDS = Path(__file__).resolve().parents[2] / "gates" / "thresholds.toml"
_GATE = (
    tomllib.loads(THRESHOLDS.read_text(encoding="utf-8"))["property_tests"]
    if THRESHOLDS.is_file()
    else {"seed": 20261129, "min_examples": 1000}
)
SEED: int = _GATE["seed"]
EXAMPLES: int = _GATE["min_examples"]

CHUNK, OVERLAP = 160, 96  # half the overlap (48) exceeds every inline secret used here
INVISIBLES = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202e\u2066\U000e0041\x00\x7f"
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


def pem_block(lines: list[str]) -> str:
    return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----"


SECRETS = st.one_of(
    st.text(ALNUM, min_size=36, max_size=36).map(
        lambda body: ("secret_github_classic", "ghp_" + body)
    ),
    st.text(UPPER, min_size=16, max_size=16).map(
        lambda body: ("secret_aws_access_key_id", "AKIA" + body)
    ),
    st.lists(st.text(ALNUM, min_size=1, max_size=64), min_size=1, max_size=8).map(
        lambda lines: ("secret_private_key", pem_block(lines))
    ),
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
    around=INSERTS,
    glued=st.sampled_from(["", "left", "right", "both"]),
)
def test_a_secret_at_any_offset_is_found_once_and_never_leaks(
    secret, left, right, inside, around, glued
):
    code, value = secret
    inline = code != "secret_private_key"
    disguised = disguise(value, inside) if inline else value
    if glued and inline:
        # A word character against it: not a token in the whole text, so no window edge
        # (with no context beyond it) may make one of it.
        before = "x" if glued in ("left", "both") else " "
        after = "x " if glued in ("right", "both") else " "
        text = filler(left, around) + before + disguised + after + filler(right, around)
        decision = run(text)
        assert [item for item in decision.findings if item.code == code] == []
        check_spans(text, decision)
        return
    prefix = filler(left, around) + " "
    text = prefix + disguised + " " + filler(right, around)
    decision = run(text)

    hits = [item for item in decision.findings if item.code == code]
    assert [(item.start, item.end) for item in hits] == [
        (len(prefix), len(prefix) + len(disguised))
    ]
    assert decision.text is not None
    assert value not in strip_invisible(decision.text)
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
