"""Inline suppressions: ``guardtrellis: ignore[<code>]`` on a finding's line.

The marker names one or more finding codes (``ignore[pii_email]``,
``ignore[pii_email, pii_phone]``); there is no blanket form. It suppresses a finding of a
named code when it sits on the line where the finding starts (before it) or where it ends
(after it), never inside the finding. Every Unicode line break ends a line, so a marker
cannot hide on what an editor shows as another line.

Markers are indexed once per text by (line, code), so each finding is checked in
logarithmic time however many markers and findings a line holds.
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
    """The markers of one text, by line and code."""

    def __init__(self, text: str):
        self._break_ends = [match.end() for match in re.finditer(_BREAK, text)]
        # (line, code) -> the markers on that line naming that code, in text order. They
        # never overlap, so the first ends earliest and the last starts latest.
        self._index: dict[tuple[int, str], list[tuple[int, int]]] = {}
        for match in re.finditer(MARKER, text):
            line = self._line(match.start())
            for code in {code.strip() for code in match.group(1).split(",")}:
                self._index.setdefault((line, code), []).append((match.start(), match.end()))
        self.size = len(text)

    def __bool__(self) -> bool:
        return bool(self._index)

    def _line(self, index: int) -> int:
        """The number of the line holding ``index``: how many line breaks end by it."""
        return bisect.bisect_right(self._break_ends, index)

    def suppresses(self, code: str, start: int, end: int) -> bool:
        """Whether a marker on the finding's first line before it, or on its last line
        after it, names ``code``."""
        if not self._index or not 0 <= start < end <= self.size:
            return False
        before = self._index.get((self._line(start), code))
        if before and before[0][1] <= start:
            return True
        after = self._index.get((self._line(end - 1), code))
        return after is not None and after[-1][0] >= end


def markers(text: str) -> Markers | None:
    """The markers of ``text``, or None when it has none (the common case)."""
    if "guardtrellis:" not in text:
        return None
    found = Markers(text)
    return found if found else None


def codes(text: str) -> Sequence[frozenset[str]]:
    """The code sets each marker in ``text`` names, in order, for tests and doctor."""
    if "guardtrellis:" not in text:
        return []
    return [
        frozenset(code.strip() for code in match.group(1).split(","))
        for match in re.finditer(MARKER, text)
    ]
