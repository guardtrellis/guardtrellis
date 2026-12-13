"""Matching for vendor-prefixed formats, credential assignments and evasion-resistant views.

The patterns are in guardtrellis.detectors.secrets. Findings carry static codes only;
matched text never leaves this module.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import json
import math
import re
import string
import unicodedata
from array import array
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache

from .detectors.allowlist import documented_secret, key_marker
from .detectors.catalogue import CLASS_BY_CODE
from .detectors.lazy import LazyPattern
from .detectors.secrets import (
    ANY_PRIVATE_KEY_HEADER,
    ASSIGNMENTS,
    AUTHORIZATION_BEARER,
    CASE_INSENSITIVE,
    CONTEXT_AFTER,
    CONTEXT_BEFORE,
    CONTEXTUAL,
    DEFAULT_ASSIGNMENTS,
    DEFAULT_STRIPE,
    DEFAULT_URI,
    ENV_SECRET,
    ENV_SECRET_HINTS,
    ENV_WORD_CHARS,
    GLUED,
    GLUED_HINTS,
    HINTS,
    LITERAL,
    LITERAL_CHAINS,
    MAX_ENV_NAME_CHARS,
    MAX_GLUED_WORD_CHARS,
    MAX_PEM_CHARS,
    MAX_URI_SCHEME_CHARS,
    MIN_ASSIGNMENT_ENTROPY,
    MIN_BEARER_ENTROPY,
    MIN_ENV_SECRET_CHARS,
    MIN_ENV_SECRET_ENTROPY,
    MIN_PASSPHRASE_WORDS,
    MIN_URI_PASSWORD_CHARS,
    MIN_URI_PASSWORD_ENTROPY,
    NAMED_ENTITIES,
    PEM_BODY,
    PREFIXED,
    TOKEN_START,
    URI_SCHEME_END,
    VALUE_SEGMENT,
    WEAK,
    WORD_VOWEL,
)
from .detectors.secrets import CODE_VALUE as _CODE
from .detectors.secrets import CONFUSABLES as _CONFUSABLES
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

MAX_JSON_STRING_CHARS = 500_000
COVERAGE_PARTIAL_JSON = "coverage_partial_json"

# Pattern data lives in guardtrellis.detectors; these names stay importable from here.
WEAK_CODES = frozenset(code for code, kind in CLASS_BY_CODE.items() if kind == "secret_weak")


class _Hints:
    """Answers "could this pattern match here?", lower-casing the text only if asked."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._lowered: str | None = None
        self._found: dict[str, bool] = {}  # each fragment is looked for once per text

    def __call__(self, name: str) -> bool:
        if name in CASE_INSENSITIVE:
            if self._lowered is None:
                self._lowered = self.text.lower()
            return any(fragment in self._lowered for fragment in HINTS[name])
        return any(self.has(fragment) for fragment in HINTS[name])

    def has(self, fragment: str) -> bool:
        """Whether the text as written holds ``fragment``."""
        found = self._found.get(fragment)
        if found is None:
            found = self._found[fragment] = fragment in self.text
        return found


def _near(text: str, start: int, end: int, keyword: re.Pattern[str]) -> bool:
    window = keyword.search(text, max(0, start - CONTEXT_BEFORE), end + CONTEXT_AFTER)
    return window is not None


def find_prefixed(text: str, *, hinted: _Hints | None = None) -> Iterator[Finding]:
    """Strong and context-anchored vendor formats, then weak ones."""
    hinted = _Hints(text) if hinted is None else hinted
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
    yield from _glued(text, hinted)


def _glued(text: str, hinted: _Hints) -> Iterator[Finding]:
    """The longest vendor prefixes with a word glued in front (GLUED): the finding runs
    from the glued word's start, when the token's body looks generated."""
    for name, pattern in GLUED.items():
        if not hinted.has(GLUED_HINTS[name]):
            continue
        for match in pattern.finditer(text):
            start = match.start()
            if start == 0 or not (text[start - 1].isascii() and text[start - 1].isalnum()):
                continue  # not glued: PREFIXED reads it, with its boundary
            body = match.group("body")
            if not (
                any(c.isupper() for c in body)
                and any(c.islower() for c in body)
                and any(c.isdigit() for c in body)
            ) or documented_secret(match.group()):
                continue
            glue = start
            while (
                glue > 0
                and start - glue < MAX_GLUED_WORD_CHARS
                and text[glue - 1].isascii()
                and text[glue - 1].isalnum()
            ):
                glue -= 1
            yield Finding(f"secret_{name}", glue, match.end())


def find_joined_literals(text: str, find: Callable[[str], Iterable[Finding]]) -> Iterator[Finding]:
    """Tokens split over adjacent string literals in code (LITERAL_CHAINS), found by
    ``find`` in the literals joined. A finding inside one literal is the direct pass's;
    one that crosses literals covers them from the first it touches to the last."""
    if '"' not in text and "'" not in text:
        return
    batch: list[list[re.Match[str]]] = []
    for chain in _chains(text):
        literals = list(LITERAL.finditer(text, chain.start(), chain.end()))
        if len(literals) < 2:
            continue
        if "PRIVATE KEY" in "".join(map(_content, literals)):
            # A key's footer and material are searched for further than any separator.
            yield from _read([literals], find)
        else:
            batch.append(literals)
    yield from _read(batch, find)


# Between chains read in one call of ``find`` (review 1, N2: one call per text, not per
# chain): line breaks end every token, value and URI, and NULs, as many as CONTEXT_BEFORE,
# end a keyword's whitespace and keep a keyword in one chain from being near the next.
_CHAIN_SEPARATOR = "\n" + "\x00" * max(CONTEXT_BEFORE, CONTEXT_AFTER) + "\n"


def _read(
    chains: list[list[re.Match[str]]], find: Callable[[str], Iterable[Finding]]
) -> Iterator[Finding]:
    """The findings that cross literals in ``chains``, joined with _CHAIN_SEPARATOR."""
    literals: list[re.Match[str]] = []
    starts: list[int] = []  # where each literal's content starts in the joined text
    bounds: list[tuple[int, int]] = []  # where each chain starts and ends in it
    pieces: list[str] = []
    size = 0
    for chain in chains:
        if pieces:
            pieces.append(_CHAIN_SEPARATOR)
            size += len(_CHAIN_SEPARATOR)
        first = size
        for literal in chain:
            content = _content(literal)
            literals.append(literal)
            starts.append(size)
            pieces.append(content)
            size += len(content)
        bounds.append((first, size))
    if not bounds:
        return
    ends = [end for _, end in bounds]
    for finding in find("".join(pieces)):
        if finding.start is None or finding.end is None:
            continue
        index = bisect_right(ends, finding.start)  # the chain the finding starts in
        if index == len(bounds) or finding.start < bounds[index][0]:
            continue  # in a separator
        first = bisect_right(starts, finding.start) - 1
        last = bisect_right(starts, min(finding.end, ends[index]) - 1) - 1
        if first != last:
            yield Finding(finding.code, literals[first].start(), literals[last].end())


def _chains(text: str) -> Iterator[re.Match[str]]:
    """The chains, in text order and not overlapping, as one pattern for both quote
    characters would find them: the earliest next match of either LITERAL_CHAINS pattern,
    each searched again from where the last chain ends if its own match started inside."""
    pending = [pattern.search(text) for pattern in LITERAL_CHAINS]
    while True:
        found = [match for match in pending if match is not None]
        if not found:
            return
        chain = min(found, key=lambda match: match.start())
        yield chain
        end = chain.end()
        pending = [
            match if match is None or match.start() >= end else pattern.search(text, end)
            for pattern, match in zip(LITERAL_CHAINS, pending, strict=True)
        ]


def _content(literal: re.Match[str]) -> str:
    content = literal.group("double")
    return literal.group("single") if content is None else content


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


def find_assignments(
    text: str, names: Sequence[str] | None = None, *, hinted: _Hints | None = None
) -> Iterator[Finding]:
    """Keyword-anchored values: every assignment family, or only ``names``."""
    hinted = _Hints(text) if hinted is None else hinted
    for name, pattern in ASSIGNMENTS.items():
        if (names is not None and name not in names) or not hinted(name):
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
# The default pack's precise forms of the opt-in families (detection boost). The opt-in
# detectors (_connection_strings, _stripe_keys, every assignment family) keep their
# frozen contracts; these read only values that look generated.
# ---------------------------------------------------------------------------

# URI schemes by the family that holds them, and their codes (the opt-in families').
_URI_FAMILIES = {
    "postgresql": ("connection", "secret_postgresql_uri"),
    "postgres": ("connection", "secret_postgresql_uri"),
    "mongodb": ("connection", "secret_mongodb_uri"),
    "mongodb+srv": ("connection", "secret_mongodb_uri"),
    "mysql": ("extended_uris", "secret_mysql_uri"),
    "mariadb": ("extended_uris", "secret_mysql_uri"),
    "redis": ("extended_uris", "secret_redis_uri"),
    "rediss": ("extended_uris", "secret_redis_uri"),
    "amqp": ("extended_uris", "secret_amqp_uri"),
    "amqps": ("extended_uris", "secret_amqp_uri"),
}
_STRIPE_LIVE = {"s": "secret_stripe_secret_live", "r": "secret_stripe_restricted_live"}
_PERCENT = re.compile(r"%([0-9A-Fa-f]{2})")


def _generated(value: str, *, chars: int, entropy: float, cases: bool) -> bool:
    """Whether a value reads as generated: long enough, letters and digits (both cases
    when ``cases``), enough entropy, and neither a placeholder nor a documented example.
    A value with a vendor prefix is the vendor detectors' to judge."""
    if len(value) < chars or not any(c.isdigit() for c in value):
        return False
    if TOKEN_START.match(value):
        return False
    if cases:
        if not (any(c.isupper() for c in value) and any(c.islower() for c in value)):
            return False
    elif not any(c.isalpha() for c in value):
        return False
    return _entropy(value) >= entropy and secret_like(value) and not documented_secret(value)


def find_formats(text: str, skip: frozenset[str], *, assignments: bool) -> Iterator[Finding]:
    """find_prefixed, find_default_pack and, when ``assignments``, every assignment family,
    sharing one _Hints: the text is lower-cased once for all three (review 1, N2)."""
    hinted = _Hints(text)
    yield from find_prefixed(text, hinted=hinted)
    yield from find_default_pack(text, skip, hinted=hinted)
    if assignments:
        yield from find_assignments(text, hinted=hinted)


def find_default_pack(
    text: str, skip: frozenset[str] = frozenset(), *, hinted: _Hints | None = None
) -> Iterator[Finding]:
    """Stripe live keys, connection URIs with a generated password, the vendor-keyword
    assignments, environment-style credential values and Authorization bearer tokens, all
    read only where the value looks generated. ``skip`` names families another pass
    covers: ``stripe``, ``connection`` (PostgreSQL, MongoDB), ``extended_uris`` (MySQL,
    MariaDB, Redis, AMQP), ``assignments`` (every assignment family is on)."""
    if "stripe" not in skip and "k_live_" in text:
        for match in DEFAULT_STRIPE.finditer(text):
            if not documented_secret(match.group()):
                code = _STRIPE_LIVE[match.group()[0]]
                yield Finding(code, match.start(), match.end())
    for match in _uri_matches(text):  # nothing to read without a "://"
        family, code = _URI_FAMILIES[match.group("scheme").lower()]
        start = match.start()
        glued = start > 0 and text[start - 1].isascii() and text[start - 1].isalnum()
        # An opted-in family's detector never reads a URI glued to a word
        # (wordpostgres://u:p@h, W3-1; or a driver-qualified mysql+pymysql://): those
        # are this pass's, on its terms.
        driver = match.group("driver")
        if family in skip and not glued and (driver is None or driver.lower() == "+srv"):
            continue
        password = _PERCENT.sub(lambda m: chr(int(m.group(1), 16)), match.group("password"))
        if _generated(
            password,
            chars=MIN_URI_PASSWORD_CHARS,
            entropy=MIN_URI_PASSWORD_ENTROPY,
            cases=False,
        ):
            yield Finding(code, match.start(), match.end())
    if "assignments" in skip:
        return
    yield from find_assignments(text, DEFAULT_ASSIGNMENTS, hinted=hinted)
    if any(hint in text for hint in ENV_SECRET_HINTS):
        yield from _env_secrets(text)
    if "earer" in text:
        for match in AUTHORIZATION_BEARER.finditer(text):
            value = match.group("value")
            if _generated(value, chars=32, entropy=MIN_BEARER_ENTROPY, cases=True):
                yield Finding("secret_bearer_token", match.start("value"), match.end("value"))


def _uri_matches(text: str) -> Iterator[re.Match[str]]:
    """DEFAULT_URI's matches, the same as its finditer gives, read only at each "://" with
    one of its schemes right before it (URI_SCHEME_END)."""
    end = 0
    position = text.find("://")
    while position >= 0:
        floor = max(end, position - MAX_URI_SCHEME_CHARS)
        scheme = URI_SCHEME_END.search(text, floor, position)
        if scheme is not None:
            for start in range(scheme.start(), position):
                match = DEFAULT_URI.match(text, start)
                if match is not None:
                    yield match
                    end = match.end()
                    break
        position = text.find("://", max(position + 3, end))


def _env_name_ok(text: str, start: int) -> bool:
    """Whether the parts of a name before its last part (which starts at ``start``) make
    it environment-style: upper-case letters and digits, each part followed by "_", not
    starting with a digit, MAX_ENV_NAME_CHARS at most."""
    cursor = start
    while cursor > 0 and _word_char(text[cursor - 1]):
        cursor -= 1
        if start - cursor > MAX_ENV_NAME_CHARS:
            return False
    before = text[cursor:start]
    if before and not before.endswith("_"):
        return False  # the last part is glued to letters (MYPASSWORD, mytoken)
    return not any(char.islower() for char in before) and not before[:1].isdigit()


def _word_char(char: str) -> bool:
    return char.isascii() and (char.isalnum() or char == "_")


def _env_secrets(text: str) -> Iterator[Finding]:
    for match in ENV_SECRET.finditer(text):
        if not _env_name_ok(text, match.start()):
            continue
        group = next(name for name in ("double", "single", "bare") if match.group(name))
        value = match.group(group)
        if _reads_as_words(value):
            continue
        if _generated(
            value, chars=MIN_ENV_SECRET_CHARS, entropy=MIN_ENV_SECRET_ENTROPY, cases=True
        ):
            yield Finding("secret_credential_assignment", match.start(group), match.end(group))


def _reads_as_words(value: str) -> bool:
    """Whether a value is words and digits (MyServiceAccountToken2): split at case
    changes, digits and punctuation, every run of letters has two or more letters and a
    vowel, and the runs average ENV_WORD_CHARS letters or more."""
    words = [part for part in VALUE_SEGMENT.findall(value) if part[0].isalpha()]
    if not words or any(len(word) < 2 or not WORD_VOWEL.search(word) for word in words):
        return False
    return sum(map(len, words)) / len(words) >= ENV_WORD_CHARS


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
    # One more level of percent decoding, bounded: %25 then two hex digits (%255F).
    r"|%25(?P<pct2>[0-7][0-9A-Fa-f])"
    r"|%(?P<pct>[0-7][0-9A-Fa-f])"
    r"|&#[xX](?P<hexref>[0-9A-Fa-f]{1,6});"
    r"|&#(?P<decref>[0-9]{1,7});"
    # A named reference: decoded when NAMED_ENTITIES has it (ASCII punctuation), else kept.
    r"|&(?P<named>[A-Za-z]{2,16});"
    r"|(?P<csi>\x1b\[[0-?]*[ -/]*[@-~])"
    r"|(?P<control>[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+)"
)
_SPECIAL_ASCII = re.compile(_ESCAPES)
_SPECIAL_ANY = LazyPattern(_ESCAPES + r"|(?P<wide>[^\x00-\x7f]+)")  # rarely needed
MAX_LISTED_WIDE = 256  # distinct non-ASCII characters to fold before matching all of them
_TRIGGER = re.compile(r"[^\t\n\r\x20-\x7e]|\\[uUx]|%[0-7][0-9A-Fa-f]|&(?:#|[A-Za-z]{2,16};)")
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
        return _SPECIAL_ANY.compiled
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
    if code < 0x80:
        return char
    folded = unicodedata.normalize("NFKC", char)
    # Decimal digits of every script read as ASCII digits (Arabic-Indic, Devanagari...).
    digit = unicodedata.decimal(folded, None) if len(folded) == 1 else None
    return folded if digit is None else str(digit)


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
        if chars.isdisjoint(_CONFUSABLES):
            return View(text, (0,), (0,), (len(text),), (1,))
        return View(_skeleton(text), (0,), (0,), (len(text),), (1,))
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
        elif kind == "named":
            named = NAMED_ENTITIES.get(match.group(kind))
            if named is None:  # not ASCII punctuation: keep the reference as written
                pieces.append(text[start:end])
                size += end - start
                continue
            folded = named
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
    view = "".join(pieces)
    if not chars.isdisjoint(_CONFUSABLES):
        view = _skeleton(view)  # one character for one: the offsets stay
    return View(view, view_starts, original_starts, original_ends, identity)


@lru_cache(maxsize=1)
def _confusable() -> re.Pattern[str]:
    """One confusable (CONFUSABLES); built from the table on first use."""
    return re.compile("[" + "".join(_CONFUSABLES) + "]")


@lru_cache(maxsize=1)
def _word_run() -> re.Pattern[str]:
    """The rest of a word from a position, as the token patterns read words: ASCII letters,
    digits, "_" and "-", and confusables. Possessive: read once."""
    return re.compile("[A-Za-z0-9_\\-" + "".join(_CONFUSABLES) + "]*+")


def _token_char(char: str) -> bool:
    return (char.isascii() and (char.isalnum() or char in "_-")) or char in _CONFUSABLES


_SKELETON = str.maketrans(_CONFUSABLES)


def _skeleton(text: str) -> str:
    """``text`` with the confusables of each word that mixes them with ASCII and whose
    skeleton starts like a token replaced by the ASCII letters they imitate. Each word is
    found from a confusable in it and read once, so the work is linear (review 1, B1)."""
    pieces: list[str] = []
    cursor = position = 0
    find, rest = _confusable().search, _word_run().match
    while (hit := find(text, position)) is not None:
        start = hit.start()
        while start > position and _token_char(text[start - 1]):
            start -= 1
        word_end = rest(text, hit.start())
        end = word_end.end() if word_end is not None else hit.end()
        position = end
        word = text[start:end]
        if not any(char.isascii() and char.isalnum() for char in word):
            continue  # Cyrillic or Greek on its own: prose, never folded
        skeleton = word.translate(_SKELETON)
        if TOKEN_START.match(skeleton) is None:
            continue
        pieces.append(text[cursor:start])
        pieces.append(skeleton)
        cursor = end
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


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
# Both are read right after a base64 run, the lookbehind says so.
_CONTINUATION = re.compile(
    r"(?<=[A-Za-z0-9+/=])[ \t]*\r?\n[ \t]*([A-Za-z0-9+/]+={0,2})(?=[ \t]*(?:\r?\n|$)|[\"'`,;])"
)
# A padded last line ends a block even with more text after it on the same line.
_PADDED_TAIL = re.compile(
    r"(?<=[A-Za-z0-9+/=])[ \t]*\r?\n[ \t]*([A-Za-z0-9+/]+={1,2})(?![A-Za-z0-9+/=_\-])"
)
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")
_SNIFF_CHARS = 64
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t\r\n]{16,}")


def envelope_end(text: str, footer: str, first: int, stop: int) -> int:
    """Where a private-key envelope whose first ``footer`` is at ``first`` ends. A footer
    can also appear inside the body, so it runs to the last one before the next header (and
    ``stop``): a mask never ends before key material (PR 148, A08)."""
    after = ANY_PRIVATE_KEY_HEADER.search(text, first + len(footer), stop)
    return text.rfind(footer, first, after.start() if after else stop) + len(footer)


def private_key_spans(
    text: str, header: re.Pattern[str] = ANY_PRIVATE_KEY_HEADER
) -> Iterator[tuple[int, int]]:
    """Private-key envelopes that hold a key, not a marker; one rule for every pass.

    An envelope ends at its last footer before the next header (searched for
    MAX_PEM_CHARS, ``envelope_end``) or, without one, at the end of the base64 body after
    the header. Whether it is a marker is judged up to its first footer.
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
            if close >= 0:
                end = envelope_end(text, footer, close, limit + len(footer))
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


# Hex and base32 runs that decode to text (detection boost): bytes.hex() or base32 of a
# line holding a token. A hex run is decoded only when its first 16 bytes read as ASCII
# text (each high nibble 2 to 7, or a tab or line break), so digests cost one regex test.
# A plain character-class run (one fast scan); boundaries and length are checked after.
_HEX_TEXT_START = re.compile(r"(?:[2-7][0-9a-fA-F]|0[9aAdD]){16}")
_BASE32_RUN = re.compile(r"[A-Z2-7]{24,}=*")
# Base32 letters as "A" in a text's UTF-8 bytes: a text without 24 in a row has no run to
# scan for (bytes.translate and find are far faster than the regex; review 1, N2).
_BASE32_BYTES = bytes.maketrans(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", b"A" * 32)
_BASE32_PADDING = frozenset({0, 1, 3, 4, 6})  # "=" counts after a whole base32 block


def _isolated(text: str, start: int, end: int, alphabet: str) -> bool:
    before = text[start - 1] if start else ""
    after = text[end] if end < len(text) else ""
    return not (before and before in alphabet) and not (after and after in alphabet)


_BASE64_CHARS = string.ascii_letters + string.digits + "+/="


def _hex_text(run: str) -> bytes | None:
    """A hex run (found as a base64 run that is all hex digits) decoded, when it reads as
    ASCII text from its start."""
    if len(run) % 2 or len(run) < 40 or len(run) > MAX_ENCODED_CHARS:
        return None
    return bytes.fromhex(run) if _HEX_TEXT_START.match(run) else None


def _other_encodings(text: str) -> Iterator[tuple[int, int, bytes]]:
    """Base32 runs, decoded, in text order (hex runs come with the base64 runs)."""
    if b"A" * 24 not in text.encode("utf-8", "surrogatepass").translate(_BASE32_BYTES):
        return
    for match in _BASE32_RUN.finditer(text):
        run, (start, end) = match.group(), match.span()
        body = run.rstrip("=")
        padding = len(run) - len(body)
        if (
            len(run) % 8 == 0
            and padding in _BASE32_PADDING
            and len(run) <= MAX_ENCODED_CHARS
            and _isolated(text, start, end, _BASE64_CHARS)
        ):
            try:
                yield start, end, base64.b32decode(run)
            except (binascii.Error, ValueError):
                continue


def _decoded_runs(text: str, budget: _Budget) -> Iterator[tuple[int, int, str]]:
    yield from _base64_runs(text, budget)
    if budget.exhausted:
        return
    for start, end, raw in _other_encodings(text):
        decoded = _as_text(raw, final=True)
        if decoded is None:
            continue
        if not budget.spend(len(decoded)):
            return
        yield start, end, decoded


def _base64_runs(text: str, budget: _Budget) -> Iterator[tuple[int, int, str]]:
    for start, end, run in _blocks(text):
        if not _plausible(run):
            hexed = _hex_text(run) if _HEX_ONLY.fullmatch(run) else None
            decoded = None if hexed is None else _as_text(hexed, final=True)
            if decoded is not None:
                if not budget.spend(len(decoded)):
                    return
                yield start, end, decoded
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


# ---------------------------------------------------------------------------
# JSON string value extraction: secrets inside parsed JSON string values whose
# double-encoded escapes (\\uXXXX) the direct and view passes cannot see.
# ---------------------------------------------------------------------------


# ponytail: structural sniff ({/[) skips full json.loads on non-JSON text;
# ceiling is false negatives on JSON not starting with { or [ (bare strings,
# numbers) — upgrade to try-always if real payloads need it.
def _find_json_string(
    text: str, value: str, search_start: int
) -> tuple[int, list[tuple[int, int]]] | None:
    """Find the JSON string literal for ``value`` in ``text`` starting from
    ``search_start``.  Returns (position_after_closing_quote, offset_map) where
    offset_map[i] = (original_offset, original_length) for decoded char i.

    Walks every ``"``-delimited run from ``search_start``, decoding it on the
    fly and comparing to ``value`` char by char; stops at the first match.
    """
    pos = search_start
    while True:
        pos = text.find('"', pos)
        if pos < 0:
            return None
        orig = pos + 1  # skip opening quote
        mapping: list[tuple[int, int]] = []
        decoded_idx = 0
        matched = True
        while orig < len(text) and decoded_idx < len(value):
            ch = text[orig]
            if ch == '"':
                break
            # Decode one JSON character and compare to expected.
            decoded_ch: str | None = None
            span = 1
            if ch == "\\" and orig + 1 < len(text):
                next_ch = text[orig + 1]
                if next_ch == "u":
                    # Check surrogate pair.
                    if orig + 11 < len(text) and text[orig + 6 : orig + 8] == "\\u":
                        try:
                            high = int(text[orig + 2 : orig + 6], 16)
                            low = int(text[orig + 8 : orig + 12], 16)
                        except ValueError:
                            high = low = 0
                        if 0xD800 <= high <= 0xDBFF and 0xDC00 <= low <= 0xDFFF:
                            cp = 0x10000 + (high - 0xD800) * 0x400 + (low - 0xDC00)
                            decoded_ch = chr(cp)
                            span = 12
                    if decoded_ch is None:
                        try:
                            decoded_ch = chr(int(text[orig + 2 : orig + 6], 16))
                        except (ValueError, OverflowError):
                            decoded_ch = None
                        span = 6
                elif next_ch in '"\\/bfnrt':
                    _ESC_MAP = {
                        '"': '"',
                        "\\": "\\",
                        "/": "/",
                        "b": "\b",
                        "f": "\f",
                        "n": "\n",
                        "r": "\r",
                        "t": "\t",
                    }
                    decoded_ch = _ESC_MAP[next_ch]
                    span = 2
                else:
                    decoded_ch = ch
                    span = 1
            else:
                decoded_ch = ch
                span = 1
            if decoded_ch is None or decoded_ch != value[decoded_idx]:
                matched = False
                break
            mapping.append((orig, span))
            orig += span
            decoded_idx += 1
        # Did we decode exactly ``value``?
        if matched and decoded_idx == len(value) and orig < len(text) and text[orig] == '"':
            closing = orig + 1
            # Skip JSON keys: a colon after the closing quote (ignoring whitespace) means
            # this quoted string is an object key, not a value.
            after = closing
            while after < len(text) and text[after] in " \t\n\r":
                after += 1
            if after < len(text) and text[after] == ":":
                pos = closing
                continue
            return closing, mapping
        # Not this string; try the next quote.
        pos = (orig + 1) if orig < len(text) else orig
        if pos >= len(text):
            return None


def _walk_json(obj: object) -> Iterator[str]:
    """Yield all string values from a parsed JSON structure, depth-first.

    Iterative to avoid RecursionError on deeply nested input.
    """
    stack: list[object] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, dict):
            # Reverse so values() order is preserved after pop.
            stack.extend(reversed(list(node.values())))
        elif isinstance(node, list):
            stack.extend(reversed(node))


def find_json_strings(
    text: str,
    find: Callable[[str], Iterable[Finding]],
) -> Iterator[Finding]:
    """Supplementary, bounded best-effort pass: parse JSON, scan string values.

    Catches secrets in double-encoded content (\\\\uXXXX → \\uXXXX in the
    parsed value) that the direct and view passes miss.  Budget-capped at
    MAX_JSON_STRING_CHARS total decoded chars; emits coverage_partial_json
    if exhausted.
    """
    # Quick structural sniff.
    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[":
        return
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return

    budget = 0
    exhausted = False
    # Track position in original text for sequential string search.
    search_pos = 0

    for value in _walk_json(parsed):
        if not value:
            continue
        budget += len(value)
        if budget > MAX_JSON_STRING_CHARS:
            exhausted = True
            break

        inner_findings = list(find(value))
        if not inner_findings:
            continue

        # Map findings back to original text offsets.
        result = _find_json_string(text, value, search_pos)
        if result is None:
            continue
        next_pos, mapping = result
        search_pos = next_pos

        for finding in inner_findings:
            if finding.start is None or finding.end is None:
                yield finding
                continue
            if finding.start >= len(mapping) or finding.end - 1 >= len(mapping):
                continue
            orig_start = mapping[finding.start][0]
            last = mapping[min(finding.end - 1, len(mapping) - 1)]
            orig_end = last[0] + last[1]
            yield Finding(finding.code, orig_start, orig_end)

    if exhausted:
        yield Finding(COVERAGE_PARTIAL_JSON)
