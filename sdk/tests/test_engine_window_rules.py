"""The engine's windowing and bookkeeping rules, called directly: windows overlap by the
overlap and cover the text exactly; window sizes are checked; a detector's answer is
trusted only when it follows the Check rules; findings of one code merge into sorted spans;
a masking pass's answer is trusted only when it covers the capped one and more; and one hit
per finding survives deduplication."""

from __future__ import annotations

import pytest

from guardtrellis import engine
from guardtrellis.models import Action, Check, Finding, Stage


@pytest.mark.parametrize(
    ("size", "chunk", "overlap", "windows"),
    [
        (5, 10, 3, [(0, 5, None)]),
        (10, 10, 3, [(0, 10, None)]),  # exactly one chunk
        (11, 10, 3, [(0, 10, 7), (7, 11, None)]),
        (24, 10, 3, [(0, 10, 7), (7, 17, 14), (14, 24, None)]),
        (25, 10, 3, [(0, 10, 7), (7, 17, 14), (14, 24, 21), (21, 25, None)]),
        (0, 10, 3, [(0, 0, None)]),
    ],
)
def test_windows_overlap_and_cover_the_text(size, chunk, overlap, windows):
    assert engine._windows(size, chunk, overlap) == windows


@pytest.mark.parametrize(
    ("chunk", "overlap"),
    [(1, 0), (100_001, 1), (10, 0), (10, 10), (10, 11), (True, 1), (10.0, 1), (10, 1.0)],
)
def test_window_sizes_out_of_range_are_refused(chunk, overlap):
    with pytest.raises(ValueError):
        engine._check_sizes(chunk, overlap)


@pytest.mark.parametrize(("chunk", "overlap"), [(2, 1), (100_000, 99_999), (100_000, 1)])
def test_window_sizes_in_range_are_accepted(chunk, overlap):
    engine._check_sizes(chunk, overlap)


class _Scanner:
    def __init__(self, answer):
        self.answer = answer

    def scan(self, text, *, stage):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


GOOD = Check(Action.BLOCK, (Finding("secret_jwt", 0, 3),))


@pytest.mark.parametrize(
    "answer",
    [
        RuntimeError("scanner failed"),
        "not a check",
        Check(Action.BLOCK, ()),  # blocking without findings
        Check(Action.ALLOW, (Finding("secret_jwt"),)),  # allowing with findings
        Check(Action.BLOCK, (Finding("Secret-JWT", 0, 1),)),  # not a static code
        Check(Action.BLOCK, (Finding("secret_jwt", 0, 99),)),  # past the window
        Check(Action.BLOCK, (Finding("secret_jwt", 3, 2),)),  # backwards
        Check(Action.BLOCK, (Finding("secret_jwt", -1, 2),)),
        Check(Action.BLOCK, (Finding("secret_jwt", 0, None),)),  # half a span
    ],
)
def test_an_answer_off_the_check_rules_is_not_trusted(answer):
    assert engine._check(_Scanner(answer), "abcdef", Stage.INPUT) is None


@pytest.mark.parametrize(
    "answer",
    [
        GOOD,
        Check(),
        Check(Action.WARN, (Finding("over_cap"),)),  # no span at all is allowed
        Check(Action.BLOCK, (Finding("secret_jwt", 6, 6),)),  # at the window's end
    ],
)
def test_an_answer_on_the_check_rules_is_returned(answer):
    assert engine._check(_Scanner(answer), "abcdef", Stage.INPUT) is answer


def test_over_cap_markers_have_no_span():
    assert engine._over_cap(Check(Action.WARN, (Finding("over_cap"),)))
    assert engine._over_cap(Check(Action.WARN, (Finding("finding_limit_exceeded"),)))
    assert not engine._over_cap(Check(Action.WARN, (Finding("over_cap", 0, 1),)))
    assert not engine._over_cap(GOOD)


def test_spans_are_merged_per_code_and_sorted():
    check = Check(
        Action.BLOCK,
        (
            Finding("a", 5, 7),
            Finding("a", 0, 2),
            Finding("a", 2, 3),  # touching: merged
            Finding("a", 6, 9),  # overlapping: merged
            Finding("b", 1, 2),
            Finding("b", 4, 4),  # empty: dropped
            Finding("c"),  # no span: dropped
        ),
    )
    assert engine._spans(check) == {"a": [(0, 3), (5, 9)], "b": [(1, 2)]}


def _check(*spans: tuple[str, int, int]) -> Check:
    return Check(Action.BLOCK, tuple(Finding(code, start, end) for code, start, end in spans))


@pytest.mark.parametrize(
    ("full", "capped", "covers"),
    [
        (_check(("a", 0, 10)), _check(("a", 2, 4)), True),
        (_check(("a", 0, 4), ("a", 6, 9)), _check(("a", 0, 4)), True),
        (_check(("a", 0, 4)), _check(("a", 0, 4)), False),  # no more than the capped answer
        (_check(("a", 0, 3), ("b", 0, 9)), _check(("a", 0, 4)), False),  # does not hold it
        (_check(("b", 0, 10)), _check(("a", 2, 4)), False),  # another code
        (_check(("a", 5, 10)), _check(("a", 2, 4)), False),  # starts after it
    ],
)
def test_a_masking_answer_is_trusted_only_when_it_covers_and_exceeds(full, capped, covers):
    assert engine._covers(full, capped) is covers


def _hit(code: str, start: int | None, end: int | None, detector: str = "d", failed: bool = False):
    return engine.Hit(Finding(code, start, end), detector, failed)


def _key(hit: engine.Hit) -> tuple:
    return (hit.finding.code, hit.finding.start, hit.finding.end, hit.detector, hit.failed)


def test_one_hit_survives_per_finding():
    hits = [
        _hit("a", 0, 5),
        _hit("a", 0, 5),  # identical
        _hit("a", 3, 8),  # overlapping: the union
        _hit("a", 8, 9),  # touching: kept apart
        _hit("a", 20, 25, detector="other"),  # another detector
        _hit("b", 0, 5),  # another code
        _hit("x", None, None),
        _hit("x", None, None),  # unplaced duplicates collapse
        _hit("x", None, None, failed=True),
    ]
    assert [_key(h) for h in engine._dedupe(hits)] == [
        ("x", None, None, "d", False),
        ("x", None, None, "d", True),
        ("a", 0, 8, "d", False),
        ("a", 8, 9, "d", False),
        ("a", 20, 25, "other", False),
        ("b", 0, 5, "d", False),
    ]


def test_failure_status_follows_only_the_merged_span():
    hits = [
        _hit("a", 0, 5),
        _hit("a", 2, 3, failed=True),  # contained in a larger span
        _hit("a", 4, 8),  # a later overlap extends the failed span
        _hit("a", 8, 9),  # touching is not overlapping
        _hit("a", 12, 13, failed=True),
        _hit("a", 12, 13),  # duplicate with different status
    ]
    assert engine._dedupe(hits) == [
        _hit("a", 0, 8, failed=True),
        _hit("a", 8, 9),
        _hit("a", 12, 13, failed=True),
    ]


# --- The masking pass past the cap ----------------------------------------------------------------


class _Listing:
    """A scanner that promises to list every finding, answering ``answer`` when it must."""

    lists_every_finding = True

    def __init__(self, answer):
        self.answer = answer

    def scan(self, text, *, stage):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


CAPPED = Check(Action.BLOCK, (Finding("secret_jwt", 2, 4), Finding("over_cap")))


def _mask(scanner, window: str = "abcdefghij", start: int = 100):
    found = engine.Found([], [])
    accounted = engine._mask_window(
        scanner,
        "d",
        window,
        Stage.INPUT,
        CAPPED,
        start,
        start + len(window),
        len(window),
        lambda a, b: (a, b),
        engine._KeyBlocks(window),
        found,
    )
    return accounted, found


def test_a_scanner_that_does_not_list_every_finding_is_masked_whole():
    class Plain:
        def scan(self, text, *, stage):  # pragma: no cover - never asked
            raise AssertionError

    assert _mask(Plain())[0] is False


@pytest.mark.parametrize(
    "answer",
    [
        RuntimeError("failed"),
        Check(Action.ERROR, (Finding("scanner_error"),)),
        Check(Action.BLOCK, (Finding("secret_jwt", 2, 4), Finding("over_cap"))),  # still capped
        Check(Action.BLOCK, (Finding("secret_jwt", 2, 4),)),  # no more than the capped answer
        Check(Action.BLOCK, (Finding("secret_jwt", 5, 9),)),  # does not hold it
    ],
)
def test_an_answer_that_cannot_be_trusted_leaves_the_window_to_be_masked_whole(answer):
    accounted, found = _mask(_Listing(answer))
    assert accounted is False
    assert found.hits == [] and len(found.masks) == 0


def test_past_the_masking_bound_the_window_fails_closed():
    accounted, found = _mask(_Listing(Check(Action.ERROR, (Finding("mask_limit_exceeded"),))))
    assert accounted is True
    assert [(h.finding.code, h.detector, h.failed) for h in found.hits] == [
        ("mask_limit_exceeded", "d", True)
    ]


def test_a_trusted_answer_is_kept_as_masks_in_original_positions():
    answer = Check(
        Action.BLOCK,
        (
            Finding("secret_jwt", 6, 9),
            Finding("pii_email", 3, 3),
            Finding("x"),
            Finding("pii_email", 2, 4),
            Finding("secret_jwt", 1, 5),
        ),
    )
    accounted, found = _mask(_Listing(answer))
    assert accounted is True
    # Position-free findings cannot hide a later mask. Nested spans sort by start.
    assert list(found.masks) == [
        (101, 105, "secret_jwt"),
        (102, 104, "pii_email"),
        (106, 109, "secret_jwt"),
    ]
    assert found.hits == []
