"""Matching for vendor-prefixed formats, credential assignments and evasion-resistant views.

The patterns are in guardtrellis.detectors.secrets. Findings carry static codes only;
matched text never leaves this module.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import math
import re
import unicodedata
from array import array
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache

from .detectors.allowlist import documented_secret, key_marker
from .detectors.catalogue import CLASS_BY_CODE
from .detectors.secrets import (
    ANY_PRIVATE_KEY_HEADER,
    ASSIGNMENTS,
    CASE_INSENSITIVE,
    CONTEXT_AFTER,
    CONTEXT_BEFORE,
    CONTEXTUAL,
    HINTS,
    MAX_PEM_CHARS,
    MIN_ASSIGNMENT_ENTROPY,
    MIN_PASSPHRASE_WORDS,
    PEM_BODY,
    PREFIXED,
    WEAK,
)
from .detectors.secrets import CODE_VALUE as _CODE
from .detectors.secrets import IDENTIFIER_VALUE as _IDENTIFIER
from .detectors.secrets import PLACEHOLDER_PREFIX as _PLACEHOLDER_PREFIX
from .detectors.secrets import PLACEHOLDER_SUFFIX as _PLACEHOLDER_SUFFIX
from .detectors.secrets import PLACEHOLDER_VALUE as _PLACEHOLDER
from .detectors.secrets import PLACEHOLDER_WORD as _PLACEHOLDER_WORD
from .detectors.secrets import PLAIN_WORD as _PLAIN_WORD
from .detectors.secrets import PROSE_AFTER as _PROSE_AFTER
from .detectors.secrets import UNQUOTED_NAME as _UNQUOTED_NAME
from .detectors.secrets import VALUE_TAIL as _VALUE_TAIL
from .detectors.secrets import WORD_PHRASE as _WORD_PHRASE
from .models import Finding

# Private work budgets, independent of a caller's Guard configuration.
MAX_ENCODED_CANDIDATES = 256  # encoded runs that decode to text, per scan
MAX_ENCODED_CHARS = 16_384  # longer runs are decoded only if their start decodes to text
MAX_DECODED_BYTES = 1_000_000
MAX_ENCODED_DEPTH = 2  # base64 inside base64, once
COVERAGE_PARTIAL_ENCODED = "coverage_partial_encoded"

# Pattern data lives in guardtrellis.detectors; these names stay importable from here.
WEAK_CODES = frozenset(code for code, kind in CLASS_BY_CODE.items() if kind == "secret_weak")


class _Hints:
    """Answers "could this pattern match here?", lower-casing the text only if asked."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._lowered: str | None = None

    def __call__(self, name: str) -> bool:
        haystack = self.text
        if name in CASE_INSENSITIVE:
            if self._lowered is None:
                self._lowered = self.text.lower()
            haystack = self._lowered
        return any(fragment in haystack for fragment in HINTS[name])


def _near(text: str, start: int, end: int, keyword: re.Pattern[str]) -> bool:
    window = keyword.search(text, max(0, start - CONTEXT_BEFORE), end + CONTEXT_AFTER)
    return window is not None


def find_prefixed(text: str) -> Iterator[Finding]:
    """Strong and context-anchored vendor formats, then weak ones."""
    hinted = _Hints(text)
    for name, pattern in PREFIXED.items():
        if hinted(name):
            for match in pattern.finditer(text):
                if not documented_secret(match.group()):
                    yield Finding(f"secret_{name}", match.start(), match.end())
    for name, (pattern, keyword) in CONTEXTUAL.items():
        if hinted(name):
            for match in pattern.finditer(text):
                if _near(text, match.start(), match.end(), keyword):
                    if not documented_secret(match.group()):
                        yield Finding(f"secret_{name}", match.start(), match.end())
    for name, pattern in WEAK.items():
        if hinted(name):
            for match in pattern.finditer(text):
                if not documented_secret(match.group()):
                    yield Finding(f"secret_{name}", match.start(), match.end())


def _entropy(value: str) -> float:
    size = len(value)
    return -sum(n / size * math.log2(n / size) for n in Counter(value).values())


MIN_ASSIGNMENT_CHARS = 8  # the shortest value the assignment patterns capture


def _passphrase(phrase: str) -> bool:
    """A word phrase that may be a passphrase: no placeholder or credential word, and
    four or more words or a word in mixed case."""
    if _PLACEHOLDER_WORD.search(phrase):
        return False
    words = re.split(r"[-_.]", phrase)
    plain = all(_PLAIN_WORD.fullmatch(word) for word in words)
    return len(words) >= MIN_PASSPHRASE_WORDS or not plain


def secret_like(value: str) -> bool:
    """A keyword-anchored value that reads as a literal secret, not code or prose.

    Length and entropy are judged on the value as written, so Summer2024! keeps its !.
    Then, without string escapes or a trailing "." or ":", whole-value rules: a
    placeholder, code, a code reference, or a word phrase that is not a passphrase
    (_passphrase: correct-horse-battery-staple is one, should-not-propagate not). Last, a
    placeholder word at either end is set aside and the rest must still read as a secret
    on its own: fakehashedsecret2 and password123 do not, while a real value with
    EXAMPLE or a run of x attached does.
    """
    if len(value) < MIN_ASSIGNMENT_CHARS or len(set(value)) < 6:
        return False
    if _entropy(value) < MIN_ASSIGNMENT_ENTROPY:
        return False
    tail = _VALUE_TAIL.search(value)
    core = value if tail is None else value[: tail.start()]
    if _PLACEHOLDER.fullmatch(core) or _CODE.search(core) or _IDENTIFIER.fullmatch(core):
        return False
    if _WORD_PHRASE.fullmatch(core) and not _passphrase(core):
        return False
    rest = core
    prefix = _PLACEHOLDER_PREFIX.match(rest)
    if prefix is not None:
        rest = rest[prefix.end() :]
    suffix = _PLACEHOLDER_SUFFIX.search(rest)
    if suffix is not None:
        rest = rest[: suffix.start()]
    return rest == core or secret_like(rest.strip("-_."))


def find_assignments(text: str) -> Iterator[Finding]:
    hinted = _Hints(text)
    for name, pattern in ASSIGNMENTS.items():
        if not hinted(name):
            continue
        for match in pattern.finditer(text):
            value = match.group("value")
            start = match.start("value")
            if start == 0 or text[start - 1] not in "\"'":
                if _UNQUOTED_NAME.fullmatch(value):
                    continue
                if _WORD_PHRASE.fullmatch(value) and _PROSE_AFTER.match(text, match.end()):
                    continue
            if secret_like(value) and not documented_secret(value):
                yield Finding(f"secret_{name}", start, match.end("value"))


# ---------------------------------------------------------------------------
# Normalised view. Removed: format characters (Cf), combining and enclosing marks
# (Mn, Me), control characters other than tab/LF/CR, and terminal (ANSI CSI) escape
# sequences. Folded: NFKC per character, Unicode tag characters to the ASCII they
# shadow. Decoded: \uXXXX, \u{X..}, \UXXXXXXXX and \xXX escapes (an escaped backslash
# is kept, so parity holds), %XX for ASCII, and numeric HTML character references.
# Spans map back to original character offsets.
# ---------------------------------------------------------------------------

_ESCAPES = (
    r"(?P<backslash>\\\\)"
    r"|\\u\{(?P<brace>[0-9A-Fa-f]{1,6})\}"
    r"|\\u(?P<u4>[0-9A-Fa-f]{4})"
    r"|\\U(?P<u8>[0-9A-Fa-f]{8})"
    r"|\\x(?P<x2>[0-9A-Fa-f]{2})"
    r"|%(?P<pct>[0-7][0-9A-Fa-f])"
    r"|&#[xX](?P<hexref>[0-9A-Fa-f]{1,6});"
    r"|&#(?P<decref>[0-9]{1,7});"
    r"|(?P<csi>\x1b\[[0-?]*[ -/]*[@-~])"
    r"|(?P<control>[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+)"
)
_SPECIAL_ASCII = re.compile(_ESCAPES)
_SPECIAL_ANY = re.compile(_ESCAPES + r"|(?P<wide>[^\x00-\x7f]+)")
MAX_LISTED_WIDE = 256  # distinct non-ASCII characters to fold before matching all of them
_TRIGGER = re.compile(r"[^\t\n\r\x20-\x7e]|\\[uUx]|%[0-7][0-9A-Fa-f]|&#")
_STRIP = frozenset({"Cf", "Mn", "Me", "Cc"})
# ASCII characters that can start something the view changes (an escape, a reference,
# a terminal sequence or a control character).
_ASCII_TRIGGERS = frozenset("\\%&") | frozenset(
    map(chr, (*range(0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F))
)


@lru_cache(maxsize=64)
def _special_for(changing: frozenset[str]) -> re.Pattern[str]:
    if not changing:
        return _SPECIAL_ASCII
    if len(changing) > MAX_LISTED_WIDE:
        return _SPECIAL_ANY
    listed = "".join(re.escape(char) for char in sorted(changing))
    return re.compile(_ESCAPES + f"|(?P<wide>[{listed}]+)")


# Every special span starts with one of these: a backslash, "%", "&", a control character
# (ESC included), or a non-ASCII character the view changes.
_FIRST_ASCII = r"\\%&\x00-\x08\x0b\x0c\x0e-\x1f\x7f"


@lru_cache(maxsize=64)
def _first_for(changing: frozenset[str]) -> re.Pattern[str]:
    """The characters a match of ``_special_for(changing)`` can start with, as one
    character class: a regex engine runs a class through text far faster than the
    alternation, which it tries at every position."""
    if len(changing) > MAX_LISTED_WIDE:
        return re.compile(f"[{_FIRST_ASCII}\x80-\U0010ffff]")
    listed = "".join(re.escape(char) for char in sorted(changing))
    return re.compile(f"[{_FIRST_ASCII}{listed}]")


def _specials(text: str, changing: frozenset[str]) -> Iterator[re.Match[str]]:
    """``_special_for(changing).finditer(text)``, trying the alternation only where a
    match can start. No alternative matches an empty string, so after a match the next
    one is searched for from its end, and after a miss from the next character, exactly
    as finditer does."""
    special = _special_for(changing).match
    first = _first_for(changing).search
    position = 0
    while (candidate := first(text, position)) is not None:
        start = candidate.start()
        match = special(text, start)
        if match is None:
            position = start + 1
        else:
            position = match.end()
            yield match


@lru_cache(maxsize=8192)
def _fold(char: str) -> str:
    code = ord(char)
    if 0xE0020 <= code <= 0xE007E:  # tag characters shadow printable ASCII
        return chr(code - 0xE0000)
    if char in "\t\n\r":
        return char
    if unicodedata.category(char) in _STRIP:
        return ""
    return char if code < 0x80 else unicodedata.normalize("NFKC", char)


def _codepoint(digits: str, base: int) -> str | None:
    value = int(digits, base)
    return chr(value) if value <= 0x10FFFF else None


@dataclass(frozen=True)
class View:
    """A transformed text and a piecewise map from its offsets back to the original.

    Segment i starts at view_starts[i] and comes from original_starts[i] to
    original_ends[i]. An identity segment maps offsets one to one (its characters may
    still differ, such as a fullwidth letter folded to ASCII); any other segment is one
    decoded unit, and every offset inside it maps to the whole unit.
    """

    text: str
    view_starts: Sequence[int]
    original_starts: Sequence[int]
    original_ends: Sequence[int]
    identity: Sequence[int]

    def span(self, start: int, end: int) -> tuple[int, int]:
        first = bisect_right(self.view_starts, start) - 1
        last = bisect_right(self.view_starts, end - 1) - 1
        if self.identity[first]:
            mapped_start = self.original_starts[first] + start - self.view_starts[first]
        else:
            mapped_start = self.original_starts[first]
        if self.identity[last]:
            mapped_end = self.original_starts[last] + end - self.view_starts[last]
        else:
            mapped_end = self.original_ends[last]
        return mapped_start, mapped_end


def needs_view(text: str) -> bool:
    return _TRIGGER.search(text) is not None


def normalized_view(text: str) -> View:
    # Only non-ASCII characters that fold or vanish need visiting; the rest (accents,
    # CJK, emoji) stay inside identity segments. set() runs at C speed.
    chars = set(text)
    changing = frozenset(c for c in chars if c > "\x7f" and _fold(c) != c)
    if not changing and chars.isdisjoint(_ASCII_TRIGGERS):
        return View(text, (0,), (0,), (len(text),), (1,))
    # One pass over the special spans. Text between them, and any unit that maps one to
    # one, extends the open identity segment; a unit that changes length closes it and
    # gets a segment of its own; a removal just closes it. Compact arrays rather than
    # lists of ints: 1 MB of interleaved removals costs 8 bytes a field.
    pieces: list[str] = []
    view_starts = array("q")
    original_starts = array("q")
    original_ends = array("q")
    identity = bytearray()
    folds = {char: _fold(char) for char in changing}
    size = 0  # view characters so far
    open_start = 0  # original offset where the open identity segment starts
    open_view = 0  # and its view offset
    cursor = 0  # original text before this is in pieces
    for match in _specials(text, changing):
        kind = match.lastgroup
        assert kind is not None  # every alternative is a named group
        if kind == "backslash":  # an escaped backslash stays as written
            continue
        start, end = match.span()
        if start > cursor:
            pieces.append(text[cursor:start])
            size += start - cursor
        cursor = end
        if kind == "wide":
            if end - start == 1:
                char = text[start]
                folded = folds.get(char)
                if folded is None:
                    folded = folds[char] = _fold(char)
                units: Iterable[tuple[int, str]] = ((start, folded),)
            else:
                units = (
                    (index, folds[char] if char in folds else _fold(char))
                    for index, char in enumerate(text[start:end], start)
                )
            for index, folded in units:
                if len(folded) == 1:
                    pieces.append(folded)
                    size += 1
                    continue
                if index > open_start:
                    view_starts.append(open_view)
                    original_starts.append(open_start)
                    original_ends.append(index)
                    identity.append(1)
                if folded:
                    view_starts.append(size)
                    original_starts.append(index)
                    original_ends.append(index + 1)
                    identity.append(0)
                    pieces.append(folded)
                    size += len(folded)
                open_start = index + 1
                open_view = size
            continue
        if kind in ("csi", "control"):
            folded = ""
        else:
            value = int(match.group(kind), 10 if kind == "decref" else 16)
            if value > 0x10FFFF:  # not a code point: keep the escape as written
                pieces.append(text[start:end])
                size += end - start
                continue
            folded = _fold(chr(value))
            if len(folded) == end - start:
                pieces.append(folded)
                size += end - start
                continue
        if start > open_start:
            view_starts.append(open_view)
            original_starts.append(open_start)
            original_ends.append(start)
            identity.append(1)
        if folded:
            view_starts.append(size)
            original_starts.append(start)
            original_ends.append(end)
            identity.append(0)
            pieces.append(folded)
            size += len(folded)
        open_start = end
        open_view = size
    if len(text) > cursor:
        pieces.append(text[cursor:])
    if len(text) > open_start:
        view_starts.append(open_view)
        original_starts.append(open_start)
        original_ends.append(len(text))
        identity.append(1)
    return View("".join(pieces), view_starts, original_starts, original_ends, identity)


_SHARED: ContextVar[list[tuple[str, View]] | None] = ContextVar(
    "guardtrellis_shared_views", default=None
)


@contextmanager
def shared_views() -> Iterator[None]:
    """Let the scans inside the block share one normalised view per text.

    A Guard hands every scanner the same string until one of them changes it, so inside
    this block the secret and PII scanners build one view between them instead of two.
    The slot holds the most recent text and its view, and is emptied when the block ends,
    so nothing scanned outlives it. Outside a block each scan builds its own view and
    keeps nothing. Copied contexts (a Guard's worker threads) share the block's slot.
    """
    slot: list[tuple[str, View]] = []
    token = _SHARED.set(slot)
    try:
        yield
    finally:
        slot.clear()
        _SHARED.reset(token)


def joined_views() -> AbstractContextManager[None]:
    """``shared_views()``, or nothing when a block is already open: its slot serves."""
    return nullcontext() if _SHARED.get() is not None else shared_views()


def shared_view(text: str) -> View:
    """normalized_view(text), shared within a shared_views() block."""
    slot = _SHARED.get()
    if slot is None:
        return normalized_view(text)
    entry = next(iter(slot), None)  # a timed-out scan may still run as the block ends
    if entry is not None and entry[0] is text:
        return entry[1]
    view = normalized_view(text)
    slot[:] = [(text, view)]
    return view


# ---------------------------------------------------------------------------
# Bounded base64 decoding: a run that decodes to text containing a secret is reported
# over the whole encoded run. Lines wrapped at a fixed width are joined first.
# ---------------------------------------------------------------------------

_BASE64_RUN = re.compile(
    r"(?<![A-Za-z0-9+/_\-])(?:[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_\-]{24,}={0,2})"
    r"(?![A-Za-z0-9+/_\-=])"
)
# The next line of a wrapped block: one line break, optional indentation, a whole line.
_CONTINUATION = re.compile(r"[ \t]*\r?\n[ \t]*([A-Za-z0-9+/]+={0,2})(?=[ \t]*(?:\r?\n|$)|[\"'`,;])")
# A padded last line ends a block even with more text after it on the same line.
_PADDED_TAIL = re.compile(r"[ \t]*\r?\n[ \t]*([A-Za-z0-9+/]+={1,2})(?![A-Za-z0-9+/=_\-])")
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")
_SNIFF_CHARS = 64
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t\r\n]{16,}")


def private_key_spans(
    text: str, header: re.Pattern[str] = ANY_PRIVATE_KEY_HEADER
) -> Iterator[tuple[int, int]]:
    """Private-key envelopes that hold a key, not a marker; one rule for every pass.

    An envelope ends at its footer (searched for MAX_PEM_CHARS) or, without one, at the
    end of the base64 body after the header.
    """
    for match in header.finditer(text):
        footer = f"-----END {match.group(1)}-----"
        limit = min(len(text), match.end() + MAX_PEM_CHARS)
        close = text.find(footer, match.end(), limit + len(footer))
        if close >= 0:
            end = close + len(footer)
        else:
            body = PEM_BODY.match(text, match.end(), limit)
            end = body.end() if body else match.end()
        if not key_marker(text, match.end(), end):
            yield match.start(), end


def _plausible(run: str) -> bool:
    # Encoded text mixes cases and digits; hashes and identifiers usually do not.
    body = run.rstrip("=")
    if _HEX_ONLY.fullmatch(body) or len(body) % 4 == 1:
        return False
    return (
        any(c.isupper() for c in body)
        and any(c.islower() for c in body)
        and any(c.isdigit() for c in body)
    )


def _blocks(text: str) -> Iterator[tuple[int, int, str]]:
    """Base64 runs, with fixed-width wrapped lines (MIME 76, PEM 64) joined."""
    consumed = 0
    for match in _BASE64_RUN.finditer(text):
        start, end = match.span()
        if start < consumed:
            continue
        parts = [match.group()]
        width = end - start
        if "-" not in parts[0] and "_" not in parts[0]:
            while not parts[-1].endswith("=") and len(parts[-1]) == width:
                line = _CONTINUATION.match(text, end) or _PADDED_TAIL.match(text, end)
                if line is None or len(line.group(1)) > width:
                    break
                parts.append(line.group(1))
                end = line.end()
        consumed = end
        yield start, end, "".join(parts)


def _raw(run: str) -> bytes | None:
    body = run.rstrip("=")
    padded = body + "=" * (-len(body) % 4)
    try:
        if "-" in body or "_" in body:
            return base64.urlsafe_b64decode(padded)
        return base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None


def _as_text(raw: bytes, *, final: bool) -> str | None:
    """Decoded text if the bytes are printable UTF-8 or UTF-16LE, otherwise None."""
    odd = raw[1::2]
    if len(raw) >= 4 and odd.count(0) * 10 >= len(odd) * 9:
        try:
            decoded = raw[: len(raw) - len(raw) % 2].decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    else:
        try:
            decoded = codecs.getincrementaldecoder("utf-8")().decode(raw, final=final)
        except UnicodeDecodeError:
            return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
    return decoded if decoded and printable / len(decoded) > 0.95 else None


class _Budget:
    def __init__(self) -> None:
        self.candidates = 0
        self.decoded = 0
        self.exhausted = False

    def spend(self, decoded_chars: int) -> bool:
        self.candidates += 1
        self.decoded += decoded_chars
        if self.candidates > MAX_ENCODED_CANDIDATES or self.decoded > MAX_DECODED_BYTES:
            self.exhausted = True
        return not self.exhausted


def _decoded_runs(text: str, budget: _Budget) -> Iterator[tuple[int, int, str]]:
    for start, end, run in _blocks(text):
        if not _plausible(run):
            continue
        # Sniff the start of long runs: images and digests are skipped undecoded, unless
        # their start already shows a printable stretch (text after a short binary prefix).
        sniffed = _raw(run[:_SNIFF_CHARS]) if len(run) > _SNIFF_CHARS else None
        if (
            sniffed is not None
            and _as_text(sniffed, final=False) is None
            and not _PRINTABLE_RUN.search(sniffed)
        ):
            continue
        if sniffed is None and len(run) > MAX_ENCODED_CHARS:
            continue
        raw = _raw(run)
        if raw is None:
            continue
        decoded = _as_text(raw, final=True)
        if decoded is None:
            # Mixed bytes: search the printable stretches, as strings(1) would.
            stretches = _PRINTABLE_RUN.findall(raw)
            if not stretches:
                continue
            decoded = "\n".join(stretch.decode("ascii") for stretch in stretches)
        if not budget.spend(len(decoded)):
            return
        yield start, end, decoded


def _first_name(decoded: str, signatures: Mapping[str, re.Pattern[str]]) -> str | None:
    for name, pattern in signatures.items():
        if any(not documented_secret(match.group()) for match in pattern.finditer(decoded)):
            return name
    for finding in find_prefixed(decoded):
        return finding.code.removeprefix("secret_")
    return "private_key" if any(private_key_spans(decoded)) else None


def _search_encoded(
    text: str, signatures: Mapping[str, re.Pattern[str]], budget: _Budget, depth: int
) -> Iterator[tuple[int, int, str]]:
    for start, end, decoded in _decoded_runs(text, budget):
        name = _first_name(decoded, signatures)
        if name is None and depth < MAX_ENCODED_DEPTH:
            for *_, inner in _search_encoded(decoded, signatures, budget, depth + 1):
                name = inner
                break
        if name is not None:
            yield start, end, name
        if budget.exhausted:
            return


def find_encoded(text: str, *, legacy: Mapping[str, re.Pattern[str]]) -> Iterator[Finding]:
    """Supplementary, bounded best-effort pass over encoded runs.

    Direct detection never depends on it. Runs that decode to binary (images, digests,
    archives) are skipped. Decoding stops after MAX_ENCODED_CANDIDATES text runs or
    MAX_DECODED_BYTES; when it stops early, a span-less ``coverage_partial_encoded``
    finding says that later runs were not checked.
    """
    budget = _Budget()
    for start, end, name in _search_encoded(text, legacy, budget, 1):
        yield Finding(f"secret_encoded_{name}", start, end)
    if budget.exhausted:
        yield Finding(COVERAGE_PARTIAL_ENCODED)
