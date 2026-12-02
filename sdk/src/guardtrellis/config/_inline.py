"""Inline suppressions: ``guardtrellis: ignore[<code>]`` on a finding's line.

The marker names one or more finding codes (``ignore[pii_email]``,
``ignore[pii_email, pii_phone]``); there is no blanket form. It suppresses a finding of a
named code when it sits on the line where the finding starts (before it) or where it ends
(after it), never inside the finding. Every Unicode line break ends a line, so a marker
cannot hide on what an editor shows as another line.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Sequence

# Compiled on first use (re caches them): most texts have no marker.
MARKER = (
    r"guardtrellis:[ \t]*ignore\[[ \t]*([a-z][a-z0-9_]{0,63}(?:[ \t]*,[ \t]*[a-z][a-z0-9_]{0,63})*)"
    r"[ \t]*\]"
)
# Everything str.splitlines treats as a line boundary.
_BREAK = "\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]"


class Markers:
    """Where the markers and line breaks of one text are, found in one pass each."""

    def __init__(self, text: str):
        breaks = [(match.start(), match.end()) for match in re.finditer(_BREAK, text)]
        self._break_starts = [start for start, _ in breaks]
        self._break_ends = [end for _, end in breaks]
        self.markers: list[tuple[int, int, frozenset[str]]] = [
            (
                match.start(),
                match.end(),
                frozenset(code.strip() for code in match.group(1).split(",")),
            )
            for match in re.finditer(MARKER, text)
        ]
        self._starts = [start for start, _, _ in self.markers]
        self.size = len(text)

    def _line_start(self, index: int) -> int:
        """Where the line holding ``index`` starts: after the last break ending by it."""
        position = bisect.bisect_right(self._break_ends, index)
        return self._break_ends[position - 1] if position else 0

    def _line_end(self, index: int) -> int:
        """Where the line holding ``index`` ends: at the first break from it on."""
        position = bisect.bisect_left(self._break_starts, index)
        return self._break_starts[position] if position < len(self._break_starts) else self.size

    def _named(self, low: int, high: int, code: str) -> bool:
        """Whether a marker lying wholly in [low, high) names ``code``."""
        first = bisect.bisect_left(self._starts, low)
        for start, end, codes in self.markers[first:]:
            if start >= high:
                break
            if end <= high and code in codes:
                return True
        return False

    def suppresses(self, code: str, start: int, end: int) -> bool:
        """Whether a marker on the finding's first line before it, or on its last line
        after it, names ``code``."""
        if not self.markers or not 0 <= start < end <= self.size:
            return False
        if self._named(self._line_start(start), start, code):
            return True
        return self._named(end, self._line_end(end), code)


def markers(text: str) -> Markers | None:
    """The markers of ``text``, or None when it has none (the common case)."""
    if "guardtrellis:" not in text:
        return None
    found = Markers(text)
    return found if found.markers else None


def codes(text: str) -> Sequence[frozenset[str]]:
    """The code sets each marker in ``text`` names, for tests and doctor."""
    found = markers(text)
    return [codes for _, _, codes in found.markers] if found else []
