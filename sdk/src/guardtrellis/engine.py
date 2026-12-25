"""Chunked, normalised scanning that turns findings into allow, log, warn, redact or block,
failing closed in blocking mode. Behaviour is defined by docs/spec/decision-table.md.

How ``decide`` works:

1. **Normalise first.** Besides the text itself, the detectors read a normalised view
   (invisible and default-ignorable characters removed, and each character whose NFKC
   form is ASCII replaced by it) when it differs from the text, so a token split by a
   zero-width space or written in fullwidth letters is still found. Removing invisible
   characters can also glue a token to the word next to it, so where a self-delimiting
   token or a connection string can really start, each removal in its run is also tried
   as its end, and a token that starts at a removal is read to the next space, in
   candidates scanned apart (``_glued``; past a budget, a scan error). Spans always point
   back to the original text.
2. **Scan in chunks.** Each view is read in windows of CHUNK_CHARS (100,000, the private
   budget of the URI and Stripe detectors) that overlap by OVERLAP_CHARS; neither is a
   public argument. A finding counts only where its window shows a character on each side
   of it (or the text's own edge), so a window edge can neither make nor cut one, and
   every match shorter than OVERLAP_CHARS lies inside some window that way; duplicates from
   overlapping windows collapse. OVERLAP_CHARS is therefore the one constant to raise to
   the longest match a detector can make, plus one (the spec's minimum is 16,400). The URI
   and Stripe passes run as their own detectors in windows of twice the overlap, so their
   256-candidate budgets apply per such window, and exhausting one fails closed without
   discarding other findings. URI quote tracking starts afresh in each window, so a URI
   inside a quote opened before its window may get a wider span.
3. **Track key blocks.** A private-key block is re-measured on the whole normalised view
   (the text itself when there is none) from its ``-----BEGIN`` header to the matching
   ``-----END`` footer, however many windows it spans, and its end mapped back to the
   text; with no footer it runs to the end of the text, as in a whole-text scan. A footer
   can also appear inside the body, so the block runs to the last one before the next
   header, within MAX_PEM_CHARS of the first.
4. **Cap the report.** Past the finding cap a detector lists its first findings and an
   ``over_cap`` marker, and the engine reports at most ``MAX_FINDINGS`` findings (the first
   of every ``scan_error`` code, and the span-less notes such as
   ``coverage_partial_encoded``, which come first, always among them) plus one marker. A
   redaction past the cap masks each window that went over it whole (A12). Only invisible
   characters are located one by one, since they are removed rather than masked: the
   engine scans that window again for them (``guard.uncapped_findings``, for detectors
   that set ``lists_every_finding``), and past ``guard.MAX_MASKED_FINDINGS`` removes every
   one in the window run by run. A second answer that does not hold every finding of the
   first and more is not trusted: the whole window is masked. Under ``audit`` no such pass
   runs.
5. **Decide.** Each finding gets its class by code (``guardtrellis.detectors.catalogue``),
   the policy's action for the event kind, fitted to what the host event can do; the most
   severe action wins (``resolve_action``). A detector failure is a ``scan_error``. A
   custom detector's codes must be in the catalogue: any other code is ``scanner_error``.

**The scan budget, and the limit it sets.** One call scans at most MAX_SCAN_CHARS
(1,000,000) characters of the text, and at most as many of its normalised view, which can
be up to four times longer than the text it comes from. Both passes stop at the same
boundary between source characters; what was read is taken from how much the view
represents in full, never from lengths. Anything past that boundary, starting one
overlap of scanned characters before it (in the text or its view, whichever starts
earlier) so a match the boundary cuts is included, is a ``scan_budget_exceeded``
finding of class ``scan_error``. So an input whose scan exceeds the budget is blocked
where the host event can block, or degraded along the decision table's fail-closed path
where it cannot (warn, then log); it is never delivered as allowed, and nothing past the
budget is redacted rather than blocked. ``audit`` warns, as it does for every class.
"""

from __future__ import annotations

import bisect
import heapq
import os
import re
import unicodedata
from array import array
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from types import MappingProxyType
from typing import TYPE_CHECKING

from . import policies
from ._connection_strings import ConnectionStringLimitError, find_connection_strings
from ._secret_formats import envelope_end, shared_views
from ._stripe_keys import StripeKeyLimitError, find_stripe_keys
from .detectors.limits import MAX_CHUNK_CHARS, MAX_MATCH_CHARS
from .detectors.secrets import CONTEXT_BEFORE, MAX_PEM_CHARS, TOKEN_START
from .guard import (
    FINDING_LIMIT_EXCEEDED,
    MASK_LIMIT_EXCEEDED,
    MAX_FINDINGS,
    OVER_CAP,
    Scanner,
    capped_findings,
    uncapped_findings,
)
from .models import Action, Check, Decision, DecisionAction, Finding, Stage
from .scanners import InvisibleScanner, PIIScanner, SecretScanner, invisible_runs

if TYPE_CHECKING:
    from os import PathLike

    from .config import EffectiveConfig

__all__ = [
    "CHUNK_CHARS",
    "MAX_SCAN_CHARS",
    "OVERLAP_CHARS",
    "Detector",
    "Found",
    "Hit",
    "NormalizedText",
    "decide",
    "default_detectors",
    "find",
    "known_code",
    "normalize",
    "resolve_action",
]

# Connection-string and Stripe detection refuse longer input, so no window is longer.
CHUNK_CHARS = MAX_CHUNK_CHARS
# Matches shorter than this are always seen whole, with context, by some window: the
# longest match a detector makes plus one, and never under the 16,400 issue #5 requires.
OVERLAP_CHARS = max(16_400, MAX_MATCH_CHARS + 1)
# The most characters one call scans, of the text and of its view. Past it the input fails
# closed (scan_budget_exceeded, class scan_error): blocked, or degraded where a host cannot
# block, never allowed.
MAX_SCAN_CHARS = 1_000_000


def _severity(action: str) -> int:
    """The decision table's severity: the most severe action wins."""
    return policies.SEVERITY[action]


def _stage(kind: str) -> Stage:
    """The Stage label for a scanner call on an event kind. The table's event kinds name
    where text is going (``tool_*``, ``file_*``, otherwise toward the model); scanners do
    not depend on the stage, so an event kind added to the table still gets one."""
    if kind.startswith("tool_"):
        return Stage.TOOL
    if kind.startswith("file_"):
        return Stage.RETRIEVAL
    return Stage.INPUT


_PLACEHOLDERS = (("secret", "[SECRET]"), ("secret_weak", "[SECRET]"), ("pii", "[PII]"))
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
SCANNER_ERROR = "scanner_error"
# The part of a text past MAX_SCAN_CHARS that was never read.
SCAN_BUDGET_EXCEEDED = "scan_budget_exceeded"
# Codes the engine itself reports, with their decision-table classes.
_ENGINE_CLASSES = {SCANNER_ERROR: "scan_error", SCAN_BUDGET_EXCEEDED: "scan_error"}
# Where a scan comes from: an agent's hook, or a person's editor or command line.
_ORIGINS = ("hook", "editor", "cli")
# Event kinds whose text can be a file's content, so path excludes can apply.
_FILE_READ_KINDS = frozenset({"file_read_content", "tool_output"})


# --- Decision table ---------------------------------------------------------------------


def _fit(wanted: str, can: frozenset[str]) -> DecisionAction:
    """Step 4 of decision-table.md: the first of the wanted action and its fallbacks the
    host event can take; log when none of them is possible (every host event can log)."""
    for action in (wanted, *policies.DEGRADE[wanted]):
        if action in can:
            return DecisionAction(action)
    return DecisionAction.LOG


def _event(
    host: str | None, event: str | None, kind: str | None
) -> tuple[str, frozenset[str], policies.HostEvent | None]:
    if host is not None or event is not None:
        if host is None or event is None:
            raise ValueError("host and event go together")
        spec = policies.host_event(host, event)
        if kind is not None and kind != spec.kind:
            raise ValueError("kind does not match the host event")
        return spec.kind, spec.can, spec
    if kind is None or kind not in policies.EVENT_KINDS:
        raise ValueError("Give a host and event, or a known event kind")
    return kind, frozenset(policies.ACTIONS), None


def _rules(policy: str | None, config: EffectiveConfig | None) -> policies.Policy:
    """The named policy (default agent-default), or the one an effective config
    (``guardtrellis.config.load_effective``) puts in force. A config carries its own policy:
    ``--policy`` goes to ``load_effective``, so managed floors hold for it too."""
    if config is None:
        return policies.policy(policies.DEFAULT_POLICY if policy is None else policy)
    if policy is not None:
        raise ValueError("Give the policy to load_effective, not alongside a config")
    return config.policy


def resolve_action(
    *,
    policy: str | None = None,
    classes: Iterable[str],
    host: str | None = None,
    event: str | None = None,
    kind: str | None = None,
    config: EffectiveConfig | None = None,
) -> DecisionAction:
    """The decision-table action for findings of ``classes`` on one event.

    Give ``host`` and ``event`` (a key of ``host_events``) to fit the action to that host,
    or only ``kind`` for an event kind with every action available. No classes means allow.
    Give exactly one of ``policy`` and ``config`` (an effective config's policy).
    Unknown policies, hosts and events raise ValueError; a caller that cannot decide must
    fail closed itself.
    """
    if policy is None and config is None:
        raise TypeError("resolve_action needs a policy or a config")
    rules = _rules(policy, config)
    kind, can, _ = _event(host, event, kind)
    chosen = [_fit(rules.wanted(kind, cls), can) for cls in classes]
    return max(chosen, key=_severity, default=DecisionAction.ALLOW)


# --- Normalisation ----------------------------------------------------------------------

# Characters removed from the normalised view: C0/C1 controls except tab, LF and CR, every
# format character (Cf) and the other default-ignorable code points. A test checks this
# covers every Cc and Cf character of the running Python's Unicode database.
_INVISIBLE_CLASS = (
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f"
    "\u0890\u0891\u08e2\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\U000110bd\U000110cd"
    "\U00013430-\U0001345f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff"
)
_INVISIBLE = re.compile(f"[{_INVISIBLE_CLASS}]")
# Characters whose NFKC form is ASCII (1,439 in Unicode 16, at most four characters each).
# Every detector pattern is ASCII, so only these are folded; a test checks the set covers
# the running Python's Unicode database. Older databases fold fewer, which is checked at
# run time.
_FOLD_CLASS = (
    "\u00a0\u00aa\u00b2\u00b3\u00b9\u00ba\u0132\u0133\u017f\u01c7-\u01cc\u01f1-\u01f3"
    "\u02b0\u02b2\u02b3\u02b7\u02b8\u02e1-\u02e3\u037e\u1d2c\u1d2e\u1d30\u1d31"
    "\u1d33-\u1d3a\u1d3c\u1d3e-\u1d43\u1d47-\u1d49\u1d4d\u1d4f\u1d50\u1d52\u1d56-\u1d58"
    "\u1d5b\u1d62-\u1d65\u1d9c\u1da0\u1dbb\u1fef\u2000-\u200a\u2024-\u2026\u202f\u203c"
    "\u2047-\u2049\u205f\u2070\u2071\u2074-\u207a\u207c-\u208a\u208c-\u208e\u2090-\u2093"
    "\u2095-\u209c\u20a8\u2100-\u2102\u2105\u2106\u210a-\u210e\u2110-\u2113\u2115\u2116"
    "\u2119-\u211d\u2120-\u2122\u2124\u2128\u212a\u212c\u212d\u212f-\u2131\u2133\u2134"
    "\u2139\u213b\u2145-\u2149\u2160-\u217f\u2460-\u24ea\u2a74-\u2a76\u2c7c\u2c7d\u3000"
    "\u3250-\u325f\u32b1-\u32bf\u32cc-\u32cf\u3371-\u337a\u3380\u3381\u3383-\u338b"
    "\u338e-\u3394\u3396-\u339a\u339c-\u33a6\u33a9-\u33ad\u33b0\u33b1\u33b3-\u33b5"
    "\u33b7-\u33bb\u33bd-\u33bf\u33c2-\u33c5\u33c7-\u33dd\u33ff\ua7f2-\ua7f4\ufb00-\ufb06"
    "\ufb29\ufe10\ufe13-\ufe16\ufe19\ufe30\ufe33-\ufe38\ufe47\ufe48\ufe4d-\ufe50\ufe52"
    "\ufe54-\ufe57\ufe59-\ufe5c\ufe5f-\ufe66\ufe68-\ufe6b\uff01-\uff5e\U000107a5"
    "\U0001ccd6-\U0001ccf9\U0001d400-\U0001d454\U0001d456-\U0001d49c\U0001d49e\U0001d49f"
    "\U0001d4a2\U0001d4a5\U0001d4a6\U0001d4a9-\U0001d4ac\U0001d4ae-\U0001d4b9\U0001d4bb"
    "\U0001d4bd-\U0001d4c3\U0001d4c5-\U0001d505\U0001d507-\U0001d50a\U0001d50d-\U0001d514"
    "\U0001d516-\U0001d51c\U0001d51e-\U0001d539\U0001d53b-\U0001d53e\U0001d540-\U0001d544"
    "\U0001d546\U0001d54a-\U0001d550\U0001d552-\U0001d6a3\U0001d7ce-\U0001d7ff"
    "\U0001f100-\U0001f10a\U0001f110-\U0001f129\U0001f12b-\U0001f12e\U0001f130-\U0001f14f"
    "\U0001f16a-\U0001f16c\U0001f190\U0001fbf0-\U0001fbf9"
)
_FOLD = re.compile(f"[{_FOLD_CLASS}]")
_ASCII_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@cache
def _fold(char: str) -> str:
    """The ASCII NFKC form of one character of the fold set, or the character itself when
    this Python's Unicode database does not fold it to ASCII."""
    folded = unicodedata.normalize("NFKC", char)
    return folded if folded and folded.isascii() else char


_CHANGES = re.compile(f"(?P<drop>[{_INVISIBLE_CLASS}]+)|(?P<fold>[{_FOLD_CLASS}]+)")


@dataclass(frozen=True)
class NormalizedText:
    """A normalised view of a text, with a map from view positions back to the text.

    The map is a list of segments: in a linear segment the view and the text advance
    together; an expanded segment is one source character that NFKC turned into several.
    """

    # The view is the de-obfuscated text, so it never appears in repr (or str).
    text: str = field(repr=False)
    _starts: tuple[int, ...] = field(repr=False)
    _origins: tuple[int, ...] = field(repr=False)
    _linear: tuple[bool, ...] = field(repr=False)

    def position(self, index: int) -> int:
        """The index in the original text of the character at ``index`` in the view."""
        segment = bisect.bisect_right(self._starts, index) - 1
        origin = self._origins[segment]
        return origin + (index - self._starts[segment]) if self._linear[segment] else origin

    def span(self, start: int, end: int) -> tuple[int, int]:
        """The original span covering view characters ``start`` to ``end`` (half-open)."""
        if not 0 <= start < end <= len(self.text):
            raise ValueError("Invalid view span")
        return self.position(start), self.position(end - 1) + 1

    def cut(self, limit: int) -> tuple[NormalizedText, int]:
        """At most ``limit`` view characters ending on a boundary between source
        characters (an expansion is never split), and the original index where they end;
        -1 when the whole view fits."""
        if limit >= len(self.text):
            return self, -1
        segment = bisect.bisect_right(self._starts, limit) - 1
        if not self._linear[segment]:
            limit = self._starts[segment]
        keep = bisect.bisect_right(self._starts, limit - 1) if limit else 1
        view = NormalizedText(
            self.text[:limit], self._starts[:keep], self._origins[:keep], self._linear[:keep]
        )
        return view, self.position(limit)


def _view_index(view: NormalizedText, original: int) -> int:
    """The number of view characters that represent the first ``original`` characters."""
    if original <= 0 or not view.text:
        return 0
    if view.position(len(view.text) - 1) < original:
        return len(view.text)
    low, high = 0, len(view.text) - 1
    while low < high:  # the first view character from ``original`` onwards
        middle = (low + high) // 2
        if view.position(middle) < original:
            low = middle + 1
        else:
            high = middle
    return low


def normalize(text: str) -> NormalizedText | None:
    """The normalised view of ``text``, or None when it would equal ``text``.

    Invisible and default-ignorable characters are removed, and each character whose NFKC
    form is ASCII is replaced by it. Only those characters are visited one by one, and the
    view is at most four times as long as the text.
    """
    return _normalize(text, None)[0]


def _normalize(text: str, limit: int | None) -> tuple[NormalizedText | None, int]:
    """``normalize``, stopping soon after the view passes ``limit`` characters, so the
    work is bounded by the budget. Also returns how many characters of ``text`` the view
    represents in full: the caller decides what was read from that, never from lengths."""
    if text.isascii() and _ASCII_CONTROL.search(text) is None:
        return None, len(text)
    if _CHANGES.search(text) is None:
        return None, len(text)
    pieces: list[str] = []
    starts: list[int] = []
    origins: list[int] = []
    linear: list[bool] = []
    size = 0

    def emit(piece: str, origin: int, expanded: bool = False) -> None:
        nonlocal size
        if expanded or not linear or not linear[-1] or origins[-1] + (size - starts[-1]) != origin:
            starts.append(size)
            origins.append(origin)
            linear.append(not expanded)
        pieces.append(piece)
        size += len(piece)

    cursor = 0
    # No view is longer than four characters per source character.
    bound = 4 * len(text) + 1 if limit is None else limit
    stopped = False
    consumed = 0  # every character before this one is fully in the view
    for match in _CHANGES.finditer(text):
        if match.start() > cursor:
            emit(text[cursor : match.start()], cursor)
        consumed = match.start()
        if size > bound:
            stopped = True
            break
        cursor = match.end()
        if match.lastgroup == "drop":
            consumed = cursor
            continue
        # Never fold more of a run than can still fit under the bound.
        run, base = match.group()[: bound - size + 1], match.start()
        stopped = len(run) < match.end() - base
        folded = unicodedata.normalize("NFKC", run)
        if len(folded) == len(run) and folded.isascii():
            # The common case, such as fullwidth letters: one ASCII character each.
            emit(folded, base)
            consumed = base + len(run)
            if stopped:
                break
            continue
        for offset, char in enumerate(run):
            consumed = base + offset
            if size > bound:
                stopped = True
                break
            folded = _fold(char)
            if len(folded) == 1:
                emit(folded, base + offset)
            else:
                # An expansion is its own segment: every view character maps to the source.
                starts.append(size)
                origins.append(base + offset)
                linear.append(False)
                pieces.append(folded)
                size += len(folded)
        else:
            consumed = base + len(run)
        if stopped:
            break
    if not stopped:
        if cursor < len(text):
            emit(text[cursor:], cursor)
        consumed = len(text)
    if not starts:
        # Everything was removed; keep one segment so positions stay defined.
        starts, origins, linear = [0], [0], [True]
    view = NormalizedText("".join(pieces), tuple(starts), tuple(origins), tuple(linear))
    return view, consumed


# --- Chunked detection ------------------------------------------------------------------


@dataclass(frozen=True)
class Detector:
    """A scanner the engine runs, and the finding classes its codes fall in. Every code it
    reports must be in the detector catalogue; any other code becomes ``scanner_error``.

    ``normalized`` False reads only the original text (the invisible-character detector
    would find nothing in a view that has them removed). ``window_chars`` gives a detector
    with a per-call budget smaller windows than CHUNK_CHARS; it may not be less than twice
    OVERLAP_CHARS, so windows still advance by at least the overlap.

    Past the finding cap a window is masked whole (A12), unless the scanner sets
    ``lists_every_finding = True``, a promise that inside ``guard.uncapped_findings()`` it
    returns every finding (spans of one code may be merged); of the built-ins only the
    invisible-character scanner does, whose findings are removed rather than masked. Even
    then a second answer that does not hold every finding of the first and more is not
    trusted, and the window is masked whole.
    """

    name: str
    classes: frozenset[str]
    scanner: Callable[[], Scanner]
    normalized: bool = True
    window_chars: int | None = None

    def __post_init__(self) -> None:
        size = self.window_chars
        if size is not None and (
            type(size) is not int or not 2 * OVERLAP_CHARS <= size <= CHUNK_CHARS
        ):
            raise ValueError("window_chars must be from twice OVERLAP_CHARS to CHUNK_CHARS")


class _ConnectionStrings:
    """The URI pass of SecretScanner(connection_strings=True) on its own, so running out of
    its candidate budget does not discard the window's token and key findings."""

    name = "connection_strings"

    def scan(self, text: str, *, stage: Stage) -> Check:
        try:
            findings = tuple(find_connection_strings(text))
        except ConnectionStringLimitError:
            return Check(Action.ERROR, (Finding("connection_string_limit_exceeded"),))
        return Check(Action.BLOCK, findings) if findings else Check()


class _StripeKeys:
    """The Stripe pass of SecretScanner(stripe_keys=True) on its own, for the same reason."""

    name = "stripe_keys"

    def scan(self, text: str, *, stage: Stage) -> Check:
        try:
            findings = tuple(find_stripe_keys(text))
        except StripeKeyLimitError:
            return Check(Action.ERROR, (Finding("stripe_key_limit_exceeded"),))
        return Check(Action.BLOCK, findings) if findings else Check()


class _Secrets(SecretScanner):
    """SecretScanner without the default pack's PostgreSQL/MongoDB URI and Stripe forms:
    the engine runs those families' full passes apart (``_ConnectionStrings``,
    ``_StripeKeys``), so the same key is not reported twice."""

    _elsewhere = frozenset({"connection", "stripe"})


def _family(prefix: str) -> frozenset[str]:
    """The classes the catalogue gives codes starting with ``prefix``, and the class it
    falls back to for a code of that family it does not list."""
    catalogue, finding_class = _catalogue()
    listed = {cls for code, cls in catalogue.items() if code.startswith(prefix)}
    return frozenset(listed | {finding_class(f"{prefix}unlisted")})


def default_detectors() -> tuple[Detector, ...]:
    """The built-in detectors behind every hook policy, with the URI and Stripe opt-ins on.

    Each scanner runs in BLOCK mode so it only reports; the engine decides and masks. Their
    classes come from the detector catalogue, so a detector is skipped only when every
    class its codes can have is allowed.
    """
    secrets, pii = _family("secret_"), _family("pii_")
    invisible = frozenset({_catalogue()[1]("invisible_control")})
    # The URI and Stripe passes run apart, in the smallest windows the overlap allows, so
    # their 256-candidate budgets cover 32,800 characters each rather than 100,000.
    budgeted = 2 * OVERLAP_CHARS
    return (
        Detector("secrets", secrets, lambda: _Secrets(action=Action.BLOCK)),
        Detector("connection_strings", secrets, _ConnectionStrings, window_chars=budgeted),
        Detector("stripe_keys", secrets, _StripeKeys, window_chars=budgeted),
        Detector("pii", pii, lambda: PIIScanner(action=Action.BLOCK)),
        Detector(
            "invisible",
            invisible,
            lambda: InvisibleScanner(action=Action.BLOCK),
            normalized=False,
        ),
    )


@dataclass(frozen=True)
class Hit:
    """A finding in original-text positions, the detector that made it, and whether it
    reports a failed scan rather than something found."""

    finding: Finding
    detector: str
    failed: bool = False


class _Masks:
    """Spans the masking pass located past the cap, in original positions with their
    codes: masks only, never reported. Kept in compact arrays (16 bytes a span rather
    than a tuple's 150), one run per window, each sorted by start."""

    def __init__(self) -> None:
        self.starts = array("q")
        self.ends = array("q")
        self.codes = array("H")
        self.names: list[str] = []
        self.index: dict[str, int] = {}
        self.runs: list[int] = [0]

    def __len__(self) -> int:
        return len(self.starts)

    def add_run(self, spans: Iterable[tuple[int, int, str]]) -> None:
        """Append spans sorted by start as one run."""
        for start, end, code in spans:
            number = self.index.get(code)
            if number is None:
                number = self.index[code] = len(self.names)
                self.names.append(code)
            self.starts.append(start)
            self.ends.append(end)
            self.codes.append(number)
        if len(self.starts) != self.runs[-1]:
            self.runs.append(len(self.starts))

    def __iter__(self) -> Iterator[tuple[int, int, str]]:
        names = self.names
        for start, end, code in zip(self.starts, self.ends, self.codes, strict=True):
            yield start, end, names[code]

    def ranked(self, rank: Callable[[str], int | None]) -> list[Iterator[tuple[int, int, int]]]:
        """Each run as (start, end, rank), without the codes ``rank`` gives None."""
        found = [rank(name) for name in self.names]
        ranks = [-1 if item is None else item for item in found]
        out: list[Iterator[tuple[int, int, int]]] = []
        for low, high in zip(self.runs, self.runs[1:], strict=False):
            spans = zip(
                self.starts[low:high], self.ends[low:high], self.codes[low:high], strict=True
            )
            out.append((start, end, ranks[code]) for start, end, code in spans if ranks[code] >= 0)
        return out


@dataclass
class Found:
    """Everything the detectors found in one text, before any policy is applied.

    ``hits`` are deduplicated across windows and views and carry original-text positions;
    ``overflow`` holds the original spans of windows whose findings were not all listed
    and were not located by a masking pass, so they are masked whole; ``stopped`` is where
    a match cut by the scan budget began (the text's length when none was); ``masks``
    holds the spans (original positions) and codes the masking pass located past the cap,
    used for masking only; ``capped`` says whether any window had more findings than its
    detector listed.
    """

    hits: list[Hit]
    overflow: list[tuple[int, int]]
    # Where a match cut by the scan budget began; the text's length when none was.
    stopped: int = 0
    masks: _Masks = field(default_factory=_Masks)
    # Windows (original positions) whose invisible characters are past the masking pass's
    # bound: every one of them is removed, run by run, when the text is masked.
    strips: list[tuple[int, int]] = field(default_factory=list)
    capped: bool = False


_KEY_BLOCK_CODES = frozenset({"secret_private_key"})
_KEY_HEADER = re.compile(r"-----BEGIN ([A-Z0-9][A-Z0-9 ]{0,62})-----")


class _KeyBlocks:
    """Measures each private-key block on a whole view, with one search per footer label.
    ``normalized``: the text's own pass, measured in its normalised view instead, where a
    disguised footer shows too, and mapped back to the text (A08)."""

    def __init__(self, view: str, normalized: NormalizedText | None = None):
        self.view = view
        self.normalized = normalized
        self.known: dict[str, tuple[int, int, int]] = {}

    def end(self, start: int, fallback: int) -> int:
        view = self.normalized
        if view is None:
            end = self._footer(self.view, start)
        else:
            end = self._footer(view.text, _view_index(view, start))
        if end is None:
            return fallback
        if end < 0:
            return len(self.view)
        return end if view is None else view.position(end - 1) + 1

    def _footer(self, text: str, start: int) -> int | None:
        """Where the block starting at ``start`` ends in ``text``: None without a header
        there, -1 without a footer."""
        header = _KEY_HEADER.match(text, start)
        if header is None:
            return None
        footer = f"-----END {header.group(1)}-----"
        searched, found, end = self.known.get(footer, (-1, -1, -1))
        if not (0 <= searched <= header.end() and (found < 0 or header.end() <= found)):
            searched, found = header.end(), text.find(footer, header.end())
            # The last footer within one body's length of the first: never ending early.
            stop = found + MAX_PEM_CHARS + len(footer)
            end = -1 if found < 0 else envelope_end(text, footer, found, stop)
            self.known[footer] = (searched, found, end)
        return end


def _windows(size: int, chunk: int, overlap: int) -> list[tuple[int, int, int | None]]:
    """(start, end, next window's start or None) of windows of ``chunk`` characters, each
    overlapping the next by ``overlap``, covering ``size`` characters."""
    if size <= chunk:
        return [(0, size, None)]
    step = chunk - overlap
    windows: list[tuple[int, int, int | None]] = []
    start = 0
    while start + chunk < size:
        windows.append((start, start + chunk, start + step))
        start += step
    windows.append((start, size, None))
    return windows


def _check(scanner: Scanner, window: str, stage: Stage, *, every: bool = False) -> Check | None:
    """The detector's answer, or None when it failed or broke the Check rules ``Guard``
    enforces: a non-allow answer needs findings, allow has none, codes are static
    lowercase identifiers and spans lie inside the window. ``every``: the masking pass,
    in which a built-in scanner lists every finding (``guard.uncapped_findings``)."""
    try:
        with capped_findings():
            if every:
                with uncapped_findings():
                    check = scanner.scan(window, stage=stage)
            else:
                check = scanner.scan(window, stage=stage)
    except Exception:
        return None
    if not isinstance(check, Check) or not isinstance(check.action, Action):
        return None
    if bool(check.findings) == (check.action == Action.ALLOW):
        return None
    for item in check.findings:
        if not isinstance(item, Finding) or not isinstance(item.code, str):
            return None
        if not _CODE.fullmatch(item.code):
            return None
        if item.start is None and item.end is None:
            continue
        if type(item.start) is not int or type(item.end) is not int:
            return None
        if not 0 <= item.start <= item.end <= len(window):
            return None
    return check


def _over_cap(check: Check) -> bool:
    return any(
        item.start is None and item.code in (OVER_CAP, FINDING_LIMIT_EXCEEDED)
        for item in check.findings
    )


def _spans(check: Check) -> dict[str, list[tuple[int, int]]]:
    """Each code's findings as sorted, merged spans."""
    found: dict[str, list[tuple[int, int]]] = {}
    for item in check.findings:
        if item.start is not None and item.end is not None and item.start < item.end:
            found.setdefault(item.code, []).append((item.start, item.end))
    merged: dict[str, list[tuple[int, int]]] = {}
    for code, spans in found.items():
        out: list[tuple[int, int]] = []
        for start, end in sorted(spans):
            if out and start <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], end))
            else:
                out.append((start, end))
        merged[code] = out
    return merged


def _covers(full: Check, capped: Check) -> bool:
    """Whether the masking pass's answer holds every finding the capped answer listed,
    each inside a span of the same code, and covers more of the window than they do: the
    capped answer said there were more."""
    wide, narrow = _spans(full), _spans(capped)
    for code, spans in narrow.items():
        cover = wide.get(code, [])
        starts = [start for start, _ in cover]
        for start, end in spans:
            at = bisect.bisect_right(starts, start) - 1
            if at < 0 or cover[at][1] < end:
                return False

    def size(spans: dict[str, list[tuple[int, int]]]) -> int:
        return sum(end - start for items in spans.values() for start, end in items)

    return size(wide) > size(narrow)


def _mask_window(
    scanner: Scanner,
    detector: str,
    window: str,
    stage: Stage,
    capped: Check,
    window_start: int,
    window_end: int,
    edge: int,
    to_original: Callable[[int, int], tuple[int, int]],
    blocks: _KeyBlocks,
    found: Found,
) -> bool:
    """The masking pass for a window whose detector listed only its first findings: scan
    it again so every finding can be masked (``found.masks``). True when the window is
    accounted for: located, or failed closed with ``mask_limit_exceeded`` past the pass's
    bound. False when the second answer cannot be trusted (an error, still capped, or not
    holding every finding of the first and more), or the scanner does not declare
    ``lists_every_finding`` (a custom one): the window is then masked whole."""
    if getattr(scanner, "lists_every_finding", False) is not True:
        return False
    full = _check(scanner, window, stage, every=True)
    if full is None or full.action == Action.ERROR:
        for item in full.findings if full is not None else ():
            if item.code == MASK_LIMIT_EXCEEDED:
                if isinstance(scanner, InvisibleScanner):
                    # Invisible characters are masked by removal, which needs no spans:
                    # remove every one in the window, however dense (review 3, N5).
                    found.strips.append(to_original(window_start, window_end))
                    return True
                found.hits.append(Hit(Finding(item.code), detector, failed=True))
                return True
        return False
    if _over_cap(full) or not _covers(full, capped):
        return False
    spans: list[tuple[int, int, str]] = []
    for item in full.findings:
        if item.start is None or item.end is None or item.start == item.end:
            continue
        start, end = window_start + item.start, window_start + item.end
        if item.code in _KEY_BLOCK_CODES:
            end = blocks.end(start, edge if end == window_end else end)
        original_start, original_end = to_original(start, end)
        spans.append((original_start, original_end, item.code))
    spans.sort(key=lambda span: span[0])
    found.masks.add_run(spans)
    return True


def _scan_view(
    view: str,
    to_original: Callable[[int, int], tuple[int, int]],
    detectors: Sequence[tuple[Detector, Scanner]],
    *,
    stage: Stage,
    chunk: int,
    overlap: int,
    found: Found,
    cut: bool,
    text_end: int,
    defer: frozenset[str] = frozenset(),
    mask: bool = False,
    normalized: NormalizedText | None = None,
) -> None:
    """Scan one view. ``cut`` says the view stops before the text does (the scan budget),
    so its end is an edge like a window's; ``text_end`` is the original text's length.
    ``defer`` names detectors whose disguised private keys the view pass measures.
    ``mask``: locate every finding of a window past the cap (``_mask_window``).
    ``normalized``: the text's view, where key blocks are measured (``_KeyBlocks``)."""
    blocks = _KeyBlocks(view, normalized)
    sizes: dict[int, list[tuple[Detector, Scanner]]] = {}
    for detector, scanner in detectors:
        size = min(chunk, detector.window_chars or chunk)
        sizes.setdefault(size if size > overlap else chunk, []).append((detector, scanner))
    for size, group in sizes.items():
        for window_start, window_end, next_start in _windows(len(view), size, overlap):
            window = view[window_start:window_end]
            for detector, scanner in group:
                check = _check(scanner, window, stage)
                if check is None:
                    found.hits.append(Hit(Finding(SCANNER_ERROR), detector.name, failed=True))
                    continue
                located = (
                    mask
                    and _over_cap(check)
                    and _mask_window(
                        scanner,
                        detector.name,
                        window,
                        stage,
                        check,
                        window_start,
                        window_end,
                        len(view),
                        to_original,
                        blocks,
                        found,
                    )
                )
                _take(
                    check,
                    detector.name,
                    view,
                    window_start,
                    window_end,
                    next_start,
                    to_original,
                    blocks,
                    found,
                    cut=cut,
                    text_end=text_end,
                    defer=defer,
                    located=bool(located),
                )


def _take(
    check: Check,
    detector: str,
    view: str,
    window_start: int,
    window_end: int,
    next_start: int | None,
    to_original: Callable[[int, int], tuple[int, int]],
    blocks: _KeyBlocks,
    found: Found,
    *,
    cut: bool,
    text_end: int,
    defer: frozenset[str] = frozenset(),
    located: bool = False,
) -> None:
    """Record one window's findings. A finding counts only where the window shows a
    character on each side of it (or the text's own edge), so a window edge can neither
    make nor cut one: every match shorter than the overlap lies inside some window so.
    ``located``: a masking pass accounted for the findings past the cap, so the window is
    not masked whole."""
    failed = check.action == Action.ERROR
    _, classify = _catalogue()
    if failed and not any(
        (_ENGINE_CLASSES.get(item.code) or classify(item.code)) in ("scan_error", "over_cap")
        for item in check.findings
    ):
        # An ERROR answer fails closed even when its own codes name no failure.
        found.hits.append(Hit(Finding(SCANNER_ERROR), detector, failed=True))
    edge = len(view)
    for item in check.findings:
        if item.start is None and item.code in (OVER_CAP, FINDING_LIMIT_EXCEEDED):
            found.capped = True
            if window_end > window_start and not located:
                found.overflow.append(to_original(window_start, window_end))
            continue
        if not _known_code(item.code):
            # A code the catalogue does not list may carry anything; never echo it.
            found.hits.append(Hit(Finding(SCANNER_ERROR), detector, failed=True))
            continue
        if failed or item.start is None or item.end is None or item.start == item.end:
            found.hits.append(Hit(Finding(item.code), detector, failed))
            continue
        start, end = window_start + item.start, window_start + item.end
        if start == window_start and window_start > 0:
            continue  # no character before it here; an earlier window shows one
        through_end = False
        if item.code in _KEY_BLOCK_CODES:
            if detector in defer and _KEY_HEADER.match(view, start) is None:
                # A disguised key, found here only because the scanner normalises internally.
                # This pass cannot see its footer; the view pass finds and measures it.
                continue
            end = blocks.end(start, edge if end == window_end else end)
            through_end = cut and end == edge
        elif end == window_end and (window_end < edge or cut):
            if next_start is not None and start > next_start:
                continue  # the next window shows it with a character after it
            if next_start is None:
                # Cut by the scan budget: it may be longer, so it is not reported, and
                # the text counts as unread from where it starts.
                found.stopped = min(found.stopped, to_original(start, start + 1)[0])
                continue
            # Longer than the overlap: cover through the end rather than truncate it.
            end = edge
            through_end = cut
        original_start, original_end = to_original(start, end)
        if through_end:
            original_end = text_end
        found.hits.append(Hit(Finding(item.code, original_start, original_end), detector))


def _dedupe(hits: list[Hit]) -> list[Hit]:
    """One hit per finding: identical spans collapse, and overlapping spans of one code
    (the same secret seen in the text and in its normalised view) merge into their union.
    A failure on any part of the union remains a failure of that span."""
    unplaced: dict[tuple[str, str, bool], Hit] = {}
    spans: dict[tuple[str, str], list[tuple[int, int, bool]]] = {}
    for hit in hits:
        start, end = hit.finding.start, hit.finding.end
        if start is None or end is None:
            unplaced.setdefault((hit.finding.code, hit.detector, hit.failed), hit)
        else:
            spans.setdefault((hit.finding.code, hit.detector), []).append((start, end, hit.failed))
    out = list(unplaced.values())
    for (code, detector), items in spans.items():
        items.sort()
        remaining = iter(items)
        low, high, failed = next(remaining)
        for start, end, failure in remaining:
            if start < high or (start, end) == (low, high):
                high = max(high, end)
                failed = failed or failure
            else:
                out.append(Hit(Finding(code, low, high), detector, failed))
                low, high, failed = start, end, failure
        out.append(Hit(Finding(code, low, high), detector, failed))
    return out


def _check_sizes(chunk_chars: int, overlap_chars: int) -> None:
    if type(chunk_chars) is not int or not 2 <= chunk_chars <= CHUNK_CHARS:
        raise ValueError("chunk_chars must be an integer from 2 to 100,000")
    if type(overlap_chars) is not int or not 1 <= overlap_chars < chunk_chars:
        raise ValueError("overlap_chars must be a positive integer below chunk_chars")


def find(text: str, detectors: Sequence[Detector], *, stage: Stage = Stage.INPUT) -> Found:
    """Run ``detectors`` over ``text`` and its normalised view, in windows of CHUNK_CHARS
    overlapping by OVERLAP_CHARS, up to MAX_SCAN_CHARS. Window sizes are not a public
    choice: a smaller overlap would miss secrets at window edges."""
    # One normalised view per text, shared by the secret and PII scanners, and dropped
    # when the scan ends so nothing scanned outlives it.
    with shared_views():
        return _find(
            text,
            detectors,
            stage=stage,
            chunk_chars=CHUNK_CHARS,
            overlap_chars=OVERLAP_CHARS,
            scan_chars=MAX_SCAN_CHARS,
        )


# A token character as the secret formats' boundaries see one (detectors.secrets._B).
_TOKEN_CHAR = re.compile(r"[A-Za-z0-9_\-]")
# Where a token that may hold ".", ":", "+", "/" or "=" ends for sure.
_TOKEN_END = re.compile(r"[^A-Za-z0-9_\-.:+/=]")
# Where a connection string ends for sure.
_URI_END = re.compile(r"[\s\"'`<>]")
# Where anything a detector matches from a token start ends, in the view. Vertical tab,
# form feed and NEL are not here: the view removes them, as other invisible characters.
_SPACE = re.compile(r"[ \t\r\n]")
MIN_GLUED_CHARS = 16  # the shortest token worth a candidate
MAX_GLUED_CHARS = MAX_MATCH_CHARS  # the longest span a candidate covers


def _removals(view: NormalizedText) -> list[int]:
    """View positions where characters of the text were removed (invisible ones) between
    the view character before and this one, in order."""
    points: list[int] = []
    starts, origins, linear = view._starts, view._origins, view._linear
    for index in range(1, len(starts)):
        width = starts[index] - starts[index - 1]
        end = origins[index - 1] + (width if linear[index - 1] else 1)
        if origins[index] > end and starts[index] < len(view.text):
            points.append(starts[index])
    return points


def _glued(view: NormalizedText, budget: int) -> tuple[str, list[tuple[int, int, int]]] | None:
    """Candidates for tokens the view glued to their neighbours, as one text, and where
    each candidate's token part is in it and in the view: (offset, view start, view end).
    None when they would pass ``budget`` characters (adversarial input only: ordinary text
    gives few or none).

    Removing invisible characters can join a token to the word before or after it (a key
    with one inside and another after it: in the view the key runs into the next word and
    has no end boundary; in the text it is split). So wherever a token can start
    (``detectors.secrets.TOKEN_START``: a real prefix, at a removal or a token boundary):
    - each removal inside the token's run (``_TOKEN_END``, or ``_URI_END`` for a
      connection string) is tried as its end;
    - when it starts at a removal, the view from there to the next space or line break is
      tried too, so the detector finds the token's own end however long it is.
    Each candidate is the token part between line breaks; a keyword-anchored format gets
    up to CONTEXT_BEFORE characters of the view before it."""
    points = _removals(view)
    if not points:
        return "", []
    text = view.text
    at = set(points)
    pieces: list[str] = []
    table: list[tuple[int, int, int]] = []
    size = 0
    for match in TOKEN_START.finditer(text):
        start = match.start()
        glued_start = start in at
        if not glued_start and start > 0 and _TOKEN_CHAR.match(text, start - 1):
            continue  # inside a longer identifier, as in the view
        limit = min(len(text), start + MAX_GLUED_CHARS)
        stop = (_URI_END if match.lastgroup == "uri" else _TOKEN_END).search(text, start, limit)
        run_end = stop.start() if stop else limit
        first = bisect.bisect_right(points, start + MIN_GLUED_CHARS - 1)
        ends = points[first : bisect.bisect_left(points, run_end)]
        if glued_start:
            space = _SPACE.search(text, start, limit)
            line_end = space.start() if space else limit
            if line_end - start >= MIN_GLUED_CHARS and line_end not in ends:
                ends.append(line_end)
        if not ends:
            continue
        context = (
            text[max(0, start - CONTEXT_BEFORE) : start] if match.lastgroup == "context" else ""
        )
        for end in ends:
            piece = f"{context}\n{text[start:end]}\n"
            if size + len(piece) > budget:
                return None
            table.append((size + len(context) + 1, start, end))
            pieces.append(piece)
            size += len(piece)
    return "".join(pieces), table


def _scan_glued(
    view: NormalizedText,
    detectors: Sequence[tuple[Detector, Scanner]],
    *,
    stage: Stage,
    chunk: int,
    overlap: int,
    found: Found,
    text_end: int,
    budget: int,
    mask: bool,
) -> None:
    """Scan the candidates ``_glued`` builds. A finding counts where it overlaps a
    candidate's token part, and maps back to the text through the view; one only in the
    context before it was already found in the view. Past ``budget`` the text cannot be
    checked this way: a scan error."""
    built = _glued(view, budget)
    if built is None:
        # Not every glued token could be tried: the text is not fully checked.
        found.hits.append(Hit(Finding(SCAN_BUDGET_EXCEEDED, 0, text_end), "engine", True))
        return
    candidates, table = built
    if not candidates:
        return
    local = Found([], [], len(candidates))
    _scan_view(
        candidates,
        lambda start, stop: (start, stop),
        detectors,
        stage=stage,
        chunk=chunk,
        overlap=overlap,
        found=local,
        cut=False,
        text_end=len(candidates),
        mask=mask,
    )
    offsets = [offset for offset, _, _ in table]

    def mapped(start: int, stop: int) -> tuple[int, int] | None:
        """The text span of the token parts ``start`` to ``stop`` overlaps, or None."""
        first = max(0, bisect.bisect_right(offsets, start) - 1)
        last = max(0, bisect.bisect_right(offsets, max(start, stop - 1)) - 1)
        low = high = None
        for row in range(first, last + 1):
            offset, view_start, view_end = table[row]
            lo = max(start, offset)
            hi = min(stop, offset + view_end - view_start)
            if lo >= hi:
                continue
            a, b = view_start + lo - offset, view_start + hi - offset
            low = a if low is None else min(low, a)
            high = b if high is None else max(high, b)
        if low is None or high is None:
            return None
        return view.span(low, high)

    found.capped = found.capped or local.capped
    for hit in local.hits:
        item = hit.finding
        if item.start is None or item.end is None:
            found.hits.append(hit)  # a failed scan or a position-free note
            continue
        span = mapped(item.start, item.end)
        if span is not None:
            found.hits.append(Hit(Finding(item.code, *span), hit.detector, hit.failed))
    for start, stop in local.overflow:
        span = mapped(start, stop)
        if span is not None:
            found.overflow.append(span)
    located: list[tuple[int, int, str]] = []
    for start, stop, code in local.masks:
        span = mapped(start, stop)
        if span is not None:
            located.append((*span, code))
    located.sort(key=lambda span: span[0])
    found.masks.add_run(located)


def _find(
    text: str,
    detectors: Sequence[Detector],
    *,
    stage: Stage = Stage.INPUT,
    chunk_chars: int,
    overlap_chars: int,
    scan_chars: int = MAX_SCAN_CHARS,
    mask: bool = False,
) -> Found:
    """``find`` with chosen window sizes and scan budget, for tests only. ``mask``: run
    the masking pass on windows past the cap (``_mask_window``)."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    _check_sizes(chunk_chars, overlap_chars)
    if type(scan_chars) is not int or scan_chars < 1:
        raise ValueError("scan_chars must be a positive integer")
    found = Found([], [], len(text))
    built = [(detector, detector.scanner()) for detector in detectors]
    folded = [(detector, scanner) for detector, scanner in built if detector.normalized]
    # The budget counts what is scanned: the text, and its view when that is longer. Both
    # passes read the same original prefix, which ends between two source characters.
    prefix = text[:scan_chars]
    view, end = _normalize(prefix, scan_chars) if folded else (None, len(prefix))
    if view is not None:
        # Trim the view to what it represents in full, then to the budget.
        view, boundary = view.cut(_view_index(view, end))
        view, boundary = view.cut(scan_chars)
        if boundary >= 0:
            end = min(end, boundary)
    prefix = prefix[:end]
    cut = end < len(text)
    # The view pass reads the same prefix, so it covers every disguised key the raw pass sees.
    defer = (
        frozenset(detector.name for detector, _ in folded)
        if view is not None and view.text
        else frozenset()
    )
    _scan_view(
        prefix,
        lambda start, stop: (start, stop),
        built,
        stage=stage,
        chunk=chunk_chars,
        overlap=overlap_chars,
        found=found,
        cut=cut,
        text_end=len(text),
        defer=defer,
        mask=mask,
        normalized=view if defer else None,
    )
    if view is not None and view.text:
        _scan_view(
            view.text,
            view.span,
            folded,
            stage=stage,
            chunk=chunk_chars,
            overlap=overlap_chars,
            found=found,
            cut=cut,
            text_end=len(text),
            mask=mask,
        )
        _scan_glued(
            view,
            folded,
            stage=stage,
            chunk=chunk_chars,
            overlap=overlap_chars,
            found=found,
            text_end=len(text),
            budget=MAX_SCAN_CHARS,
            mask=mask,
        )
    if cut and built:
        # Never read, so it fails closed (scan_error). It starts one overlap before the
        # edge, measured in scanned characters of each pass, so a match the edge cuts lies
        # inside it even when invisible characters stretch it in the text.
        unread = min(found.stopped, end - overlap_chars)
        if view is not None and view.text:
            unread = min(unread, view.position(max(0, len(view.text) - overlap_chars)))
        unread = max(0, unread)
        found.hits.append(Hit(Finding(SCAN_BUDGET_EXCEEDED, unread, len(text)), "engine", True))
    found.hits = _dedupe(found.hits)
    return found


# --- Code to class ----------------------------------------------------------------------


@cache
def _catalogue() -> tuple[Mapping[str, str], Callable[[str], str]]:
    """WS1.1's CLASS_BY_CODE and finding_class (imported on first use)."""
    from .detectors import catalogue

    return catalogue.CLASS_BY_CODE, catalogue.finding_class


def _default_classifier() -> Callable[[str], str]:
    return _catalogue()[1]


def known_code(code: str) -> bool:
    """Whether the SDK can emit ``code``: in the detector catalogue, or one of the engine's
    own codes. Anything else may carry arbitrary text and is never echoed."""
    return code in _ENGINE_CLASSES or code in _catalogue()[0]


_known_code = known_code  # the engine's own call sites


# --- Decisions --------------------------------------------------------------------------


def _first(rows: Sequence[tuple[Finding, str, str]], limit: int) -> list[Finding]:
    """The first ``limit`` findings of ``rows`` (in report order), with the first finding
    of every ``scan_error`` code among them however late it comes, so a reason and the
    audit record always name why a scan could not finish."""
    keep: set[int] = set()
    seen: set[str] = set()
    for index, (finding, cls, _) in enumerate(rows):
        if cls == "scan_error" and finding.code not in seen:
            seen.add(finding.code)
            keep.add(index)
    for index in range(len(rows)):
        if len(keep) >= limit:
            break
        keep.add(index)
    return [rows[index][0] for index in sorted(keep)]


# How sensitive a masked class is: the placeholder of a merged span is its most sensitive
# class's (``_PLACEHOLDERS``), and a span of invisible characters alone is removed.
_RANK = {"secret": 3, "secret_weak": 3, "pii": 2, "invisible": 0, "over_cap": 1}
_LABELS = ("", "[REDACTED]", "[PII]", "[SECRET]")


def _mask(text: str, spans: Iterable[tuple[int, int, int]]) -> str:
    """Replace each merged span, given in order of start with its class's ``_RANK``:
    removed when only invisible characters asked for it, otherwise one placeholder named
    for the most sensitive class inside it."""
    merged: list[list[int]] = []
    for start, end, rank in spans:
        if merged and start < merged[-1][1]:
            previous = merged[-1]
            previous[1] = max(previous[1], end)
            previous[2] = max(previous[2], rank)
        else:
            merged.append([start, end, rank])
    parts, cursor = [], 0
    for start, end, rank in merged:
        parts.append(text[cursor:start])
        parts.append(_LABELS[rank])
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def decide(
    text: str,
    *,
    policy: str | None = None,
    host: str | None = None,
    event: str | None = None,
    kind: str | None = None,
    classify: Callable[[str], str] | None = None,
    detectors: Sequence[Detector] | None = None,
    config: EffectiveConfig | None = None,
    file_path: str | PathLike[str] | None = None,
    origin: str = "hook",
) -> Decision:
    """Scan ``text`` for one event and decide what happens to it.

    Give ``host`` and ``event`` for a hook, or only ``kind`` for an event kind with every
    action available. ``policy`` names a decision-table policy (default agent-default).
    ``classify`` maps a finding code to its class (default: the detector
    catalogue); ``detectors`` replaces the built-in detectors, whose codes must all be in
    the catalogue. An event kind whose classes
    no detector reports, such as ``file_read_pre`` (path rules), raises ValueError: resolve
    it with ``resolve_action``.

    ``config`` (from ``guardtrellis.config.load_effective``) applies its policy, allowlist,
    path excludes and inline suppressions; without it nothing changes. ``file_path`` (an
    absolute path) says ``text`` is the content of that file (a ``file_read_content``
    event, or a read tool's ``tool_output``): path excludes apply, and on hook events only
    such content can carry inline suppressions. An excluded read is still scanned for
    credentials unless the managed config says otherwise; ``Decision.excluded`` names the
    layer that excluded it. ``origin`` is ``hook`` for agent events (the default, and the
    only choice with a host event) or ``editor`` or ``cli`` for scans a person asked for.
    """
    return _decide(
        text,
        policy=policy,
        host=host,
        event=event,
        kind=kind,
        classify=classify,
        detectors=detectors,
        config=config,
        file_path=file_path,
        origin=origin,
        chunk_chars=CHUNK_CHARS,
        overlap_chars=OVERLAP_CHARS,
    )


def _decide(
    text: str,
    *,
    policy: str | None = None,
    host: str | None = None,
    event: str | None = None,
    kind: str | None = None,
    classify: Callable[[str], str] | None = None,
    detectors: Sequence[Detector] | None = None,
    config: EffectiveConfig | None = None,
    file_path: str | PathLike[str] | None = None,
    origin: str = "hook",
    chunk_chars: int,
    overlap_chars: int,
    scan_chars: int = MAX_SCAN_CHARS,
) -> Decision:
    """``decide`` with chosen window sizes and scan budget, for tests only."""
    rules = _rules(policy, config)
    kind, can, spec = _event(host, event, kind)
    if origin not in _ORIGINS:
        raise ValueError("origin must be hook, editor or cli")
    if spec is not None and origin != "hook":
        raise ValueError("A host event is a hook")
    if file_path is not None:
        if kind not in _FILE_READ_KINDS:
            raise ValueError("file_path is only for file reads")
        if not os.path.isabs(os.fspath(file_path)):
            raise ValueError("file_path must be absolute")
    classify = classify or _default_classifier()
    candidates = default_detectors() if detectors is None else tuple(detectors)
    if not any(cls in rules.rows[kind] for item in candidates for cls in item.classes):
        # Such as file_read_pre, decided by path rules (sensitive_path) that no content
        # detector reports: allowing it here would let any path through.
        raise ValueError("No detector reports this event kind's classes; use resolve_action")
    exclusion = config.exclusion(file_path) if config is not None and file_path else None
    if exclusion is not None:
        # An excluded read skips only the classes the exclusion covers; credentials are
        # still scanned unless the managed config says otherwise.
        row = {
            cls: "allow" if cls in exclusion.classes else a for cls, a in rules.rows[kind].items()
        }
        rules = policies.Policy(rules.name, MappingProxyType({**rules.rows, kind: row}))
    selected = [
        detector
        for detector in candidates
        if any(rules.wanted(kind, cls) != "allow" for cls in detector.classes)
    ]
    # The masking pass past the cap runs only where its spans are used: the policy redacts
    # past the cap and the host event can carry a redaction. Never under audit.
    redacts_past_cap = rules.wanted(kind, "over_cap") == "redact" and (
        "redact" in can or (spec is not None and spec.redact_via is not None)
    )
    found = (
        _find(
            text,
            selected,
            stage=_stage(kind),
            chunk_chars=chunk_chars,
            overlap_chars=overlap_chars,
            scan_chars=scan_chars,
            mask=redacts_past_cap,
        )
        if selected
        else Found([], [])
    )

    # Allowlisted and inline-suppressed findings (guardtrellis.config) are dropped here.
    drop = (
        config.finding_filter(text, origin=origin, file_content=file_path is not None)
        if config is not None and found.hits
        else None
    )
    rows: list[tuple[Finding, str, str]] = []
    for hit in found.hits:
        code = hit.finding.code
        try:
            # By code, as the catalogue says; a failed answer added its own scanner_error.
            cls = _ENGINE_CLASSES.get(code) or classify(code)
        except Exception:
            cls = "scan_error"
        if cls not in policies.FINDING_CLASSES:
            cls = "scan_error"
        if drop is not None and not hit.failed and drop(hit.finding, cls):
            continue
        wanted = rules.wanted(kind, cls)
        if wanted != "allow":
            rows.append((hit.finding, cls, wanted))
    rows.sort(
        key=lambda row: (row[0].start is not None, row[0].start or 0, row[0].end or 0, row[0].code)
    )
    listed = [finding for finding, _, _ in rows]
    classes = [cls for _, cls, _ in rows]
    wanted_actions = [wanted for _, _, wanted in rows]
    if len(listed) > MAX_FINDINGS or found.overflow or found.capped:
        over_cap = rules.wanted(kind, "over_cap")
        listed = [*_first(rows, MAX_FINDINGS), Finding(OVER_CAP)]
        if over_cap != "allow":
            classes.append("over_cap")
            wanted_actions.append(over_cap)

    final = max((_fit(w, can) for w in wanted_actions), key=_severity, default=None)
    final = final or DecisionAction.ALLOW
    wanted_max = max((DecisionAction(w) for w in wanted_actions), key=_severity, default=None)
    wanted_max = wanted_max or DecisionAction.ALLOW

    masked: str | None = None
    if "scan_error" not in classes:
        spans = [
            (finding.start, finding.end, _RANK.get(cls, 1))
            for finding, cls, wanted in rows
            if wanted in ("redact", "block")
            and finding.start is not None
            and finding.end is not None
        ]
        runs: list[Iterator[tuple[int, int, int]]] = []
        if rules.wanted(kind, "over_cap") in ("redact", "block"):
            spans.extend((start, end, _RANK["over_cap"]) for start, end in found.overflow)

            def rank(code: str) -> int | None:
                try:
                    cls = _ENGINE_CLASSES.get(code) or classify(code)
                except Exception:
                    cls = "scan_error"
                return _RANK.get(cls, 1) if rules.wanted(kind, cls) in ("redact", "block") else None

            runs = found.masks.ranked(rank)
            removal = rank("invisible_control")
            for start, end in found.strips:
                if removal is not None:
                    runs.append(
                        (low, high, removal) for low, high in invisible_runs(text, start, end)
                    )
        spans.sort(key=lambda span: span[0])
        masked = _mask(text, heapq.merge(spans, *runs, key=lambda span: span[0]))
    if final in (DecisionAction.ALLOW, DecisionAction.LOG, DecisionAction.WARN):
        delivered: str | None = text
    elif final == DecisionAction.REDACT:
        delivered = masked
    else:
        delivered = None

    counts: dict[str, int] = {}
    for cls in classes:
        counts[cls] = counts.get(cls, 0) + 1
    return Decision(
        action=final,
        wanted=wanted_max,
        policy=rules.name,
        kind=kind,
        findings=tuple(listed),
        classes=tuple(sorted(counts.items())),
        text=delivered,
        masked=masked,
        host=spec.host if spec else None,
        event=spec.event if spec else None,
        excluded=exclusion.layer if exclusion is not None else None,
    )
