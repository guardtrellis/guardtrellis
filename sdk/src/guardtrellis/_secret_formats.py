"""Vendor-prefixed secret formats, opt-in credential assignments and evasion-resistant views.

Every pattern here is bounded and anchored on a distinctive prefix or keyword. Findings
carry static codes only; matched text never leaves this module.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import math
import re
import unicodedata
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import lru_cache

from .models import Finding

# Private work budgets, independent of a caller's Guard configuration.
MAX_ENCODED_CANDIDATES = 256  # encoded runs that decode to text, per scan
MAX_ENCODED_CHARS = 16_384  # longer runs are decoded only if their start decodes to text
MAX_DECODED_BYTES = 1_000_000
MAX_ENCODED_DEPTH = 2  # base64 inside base64, once
COVERAGE_PARTIAL_ENCODED = "coverage_partial_encoded"

_B = r"(?<![A-Za-z0-9_\-])"  # token start: not inside a longer identifier
_E = r"(?![A-Za-z0-9_\-])"  # token end

# High-confidence, vendor-prefixed shapes: safe to BLOCK by default.
PREFIXED = {
    "openai_api_key": re.compile(
        _B + r"(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,250}"
        r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})" + _E,
        re.ASCII,
    ),
    "anthropic_api_key": re.compile(
        _B + r"sk-ant-(?:api|admin|sid)[0-9]{2}-[A-Za-z0-9_\-]{32,250}" + _E, re.ASCII
    ),
    "huggingface_token": re.compile(_B + r"hf_[A-Za-z0-9]{34,40}" + _E, re.ASCII),
    "slack_token": re.compile(
        _B + r"(?:xox[abeoprs]-[0-9]{6,15}-[A-Za-z0-9\-]{10,250}"
        r"|xapp-[0-9]-[A-Z0-9]{6,20}-[0-9]{6,20}-[a-z0-9]{20,100})" + _E,
        re.ASCII,
    ),
    "slack_webhook": re.compile(
        r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_\-]{20,250}",
        re.ASCII,
    ),
    "gitlab_token": re.compile(
        _B + r"(?:glpat-[0-9A-Za-z_\-]{20,64}|gldt-[0-9A-Za-z_\-]{20,64}|glptt-[0-9a-f]{40})" + _E,
        re.ASCII,
    ),
    "npm_token": re.compile(_B + r"npm_[A-Za-z0-9]{36}" + _E, re.ASCII),
    "pypi_token": re.compile(_B + r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,500}" + _E, re.ASCII),
    "sendgrid_api_key": re.compile(
        _B + r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}" + _E, re.ASCII
    ),
    "telegram_bot_token": re.compile(r"(?<![0-9])[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}" + _E, re.ASCII),
    "digitalocean_token": re.compile(_B + r"do[opr]_v1_[a-f0-9]{64}" + _E, re.ASCII),
    "shopify_token": re.compile(_B + r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}" + _E, re.ASCII),
    "azure_storage_key": re.compile(
        r"(?i:AccountKey)=(?-i:[A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])", re.ASCII
    ),
}

# Shapes too generic to stand alone: reported only with a vendor keyword nearby.
CONTEXTUAL = {
    "twilio_api_key": (
        re.compile(_B + r"SK[0-9a-fA-F]{32}" + _E, re.ASCII),
        re.compile(r"(?i:twilio)", re.ASCII),
    ),
}
CONTEXT_BEFORE = 80  # characters searched for the keyword before a match
CONTEXT_AFTER = 24  # and after it

# Real formats with weaker evidence (keys that are public by design, bearer formats that
# test fixtures use freely). Scanners report them with their weak action, WARN by default.
WEAK = {
    "google_api_key": re.compile(_B + r"AIza[0-9A-Za-z_\-]{35}" + _E, re.ASCII),
    "jwt": re.compile(
        _B
        + r"eyJ[A-Za-z0-9_\-]{10,4000}\.eyJ[A-Za-z0-9_\-]{10,8000}\.[A-Za-z0-9_\-]{10,4000}"
        + _E,
        re.ASCII,
    ),
}

# Keyword-anchored values: higher false-positive risk, so opt-in and weak.
_PLACEHOLDER = re.compile(
    r"^(?:\$|<|\{|%|#|@|\*{3}|x{3}|\.{3}|-{3}|_{3}"
    r"|change_?me|password|passwd|secret|example|sample|dummy|fake|mock|test|demo"
    r"|your[_\-]|my[_\-]|redacted|hidden|masked|null|nil|none|undefined|true|false"
    r"|todo|tbd|fixme|placeholder|insert|replace|required|optional|string|env\b"
    r"|os\.|process\.|config\.|settings\.|self\.|this\.|args\.|params\.|request\.)",
    re.IGNORECASE | re.ASCII,
)
# Code rather than a literal value: calls, indexing, interpolation, paths and URLs.
_CODE = re.compile(r"[()\[\]{}<>]|\$\{|\$\(|^(?:[~.]?/|[A-Za-z]:\\|[A-Za-z][\w+.\-]*://)")
# Identifiers and constant names (DB_PASSWORD, apiKeyValue, my.config.path).
_IDENTIFIER = re.compile(
    r"[A-Za-z]+(?:_[A-Za-z]+)+|[a-z]+(?:[A-Z][a-z]+)+|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+",
    re.ASCII,
)
MIN_ASSIGNMENT_ENTROPY = 3.0  # Shannon entropy, bits per character
ASSIGNMENTS = {
    "aws_secret_access_key": re.compile(
        r"(?i:aws_?secret_?access_?key|aws_?secret)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
        re.ASCII,
    ),
    "credential_assignment": re.compile(
        r"(?<![A-Za-z0-9])(?i:password|passwd|pwd|secret|secret_?key|client_?secret|api_?key"
        r"|apikey|access_?token|auth_?token|private_?token)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[^\s\"'`,;]{8,256})",
        re.ASCII,
    ),
    "bearer_token": re.compile(
        r"(?<![A-Za-z0-9_\-])(?i:bearer)\s+"
        r"(?P<value>[A-Za-z0-9._~+/\-]{20,4000}=*)(?![A-Za-z0-9._~+/\-=])",
        re.ASCII,
    ),
    "datadog_api_key": re.compile(
        r"(?i:dd_?api_?key|datadog_?api_?key)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[a-f0-9]{32})(?![a-f0-9])",
        re.ASCII,
    ),
}

# Codes a scanner reports with its weak action rather than its main one.
WEAK_CODES = frozenset(
    {f"secret_{name}" for name in (*WEAK, *ASSIGNMENTS)} | {f"secret_encoded_{n}" for n in WEAK}
)

# Lower-case fragments that every match of a pattern contains. A pattern runs only when
# one occurs in the lower-cased text, which keeps cost flat on text with no candidates.
HINTS: dict[str, tuple[str, ...]] = {
    "openai_api_key": ("sk-",),
    "anthropic_api_key": ("sk-ant-",),
    "huggingface_token": ("hf_",),
    "slack_token": ("xox", "xapp-"),
    "slack_webhook": ("hooks.slack.com/",),
    "gitlab_token": ("glpat-", "gldt-", "glptt-"),
    "npm_token": ("npm_",),
    "pypi_token": ("pypi-ageichlwas5vcmc",),
    "sendgrid_api_key": ("sg.",),
    "telegram_bot_token": (":aa",),
    "digitalocean_token": ("_v1_",),
    "shopify_token": ("shpat_", "shpss_", "shpca_", "shppa_"),
    "azure_storage_key": ("accountkey=",),
    "twilio_api_key": ("sk",),
    "google_api_key": ("aiza",),
    "jwt": ("eyj",),
    "aws_secret_access_key": ("aws",),
    "credential_assignment": ("pass", "pwd", "secret", "api", "token"),
    "bearer_token": ("bearer",),
    "datadog_api_key": ("dd", "datadog"),
}


def _hinted(name: str, lowered: str) -> bool:
    return any(fragment in lowered for fragment in HINTS[name])


def _near(text: str, start: int, end: int, keyword: re.Pattern[str]) -> bool:
    window = keyword.search(text, max(0, start - CONTEXT_BEFORE), end + CONTEXT_AFTER)
    return window is not None


def find_prefixed(text: str) -> Iterator[Finding]:
    """Strong and context-anchored vendor formats, then weak ones."""
    lowered = text.lower()
    for name, pattern in PREFIXED.items():
        if _hinted(name, lowered):
            for match in pattern.finditer(text):
                yield Finding(f"secret_{name}", match.start(), match.end())
    for name, (pattern, keyword) in CONTEXTUAL.items():
        if _hinted(name, lowered):
            for match in pattern.finditer(text):
                if _near(text, match.start(), match.end(), keyword):
                    yield Finding(f"secret_{name}", match.start(), match.end())
    for name, pattern in WEAK.items():
        if _hinted(name, lowered):
            for match in pattern.finditer(text):
                yield Finding(f"secret_{name}", match.start(), match.end())


def _entropy(value: str) -> float:
    size = len(value)
    return -sum(n / size * math.log2(n / size) for n in Counter(value).values())


def secret_like(value: str) -> bool:
    """A keyword-anchored value that reads as a literal secret, not code or prose."""
    if len(set(value)) < 6 or _PLACEHOLDER.match(value) or _CODE.search(value):
        return False
    if _IDENTIFIER.fullmatch(value):
        return False
    return _entropy(value) >= MIN_ASSIGNMENT_ENTROPY


def find_assignments(text: str) -> Iterator[Finding]:
    lowered = text.lower()
    for name, pattern in ASSIGNMENTS.items():
        if not _hinted(name, lowered):
            continue
        for match in pattern.finditer(text):
            if secret_like(match.group("value")):
                yield Finding(f"secret_{name}", match.start("value"), match.end("value"))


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


@lru_cache(maxsize=64)
def _special_for(changing: frozenset[str]) -> re.Pattern[str]:
    if not changing:
        return _SPECIAL_ASCII
    if len(changing) > MAX_LISTED_WIDE:
        return _SPECIAL_ANY
    listed = "".join(re.escape(char) for char in sorted(changing))
    return re.compile(_ESCAPES + f"|(?P<wide>[{listed}]+)")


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
    """A transformed text and a piecewise map from its offsets back to the original."""

    text: str
    view_starts: tuple[int, ...]
    original_starts: tuple[int, ...]
    original_ends: tuple[int, ...]
    identity: tuple[bool, ...]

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


class _Builder:
    def __init__(self) -> None:
        self.pieces: list[str] = []
        self.size = 0
        self.view_starts: list[int] = []
        self.original_starts: list[int] = []
        self.original_ends: list[int] = []
        self.identity: list[bool] = []

    def add(self, piece: str, start: int, end: int, identity: bool) -> None:
        if not piece:
            return
        self.view_starts.append(self.size)
        self.original_starts.append(start)
        self.original_ends.append(end)
        self.identity.append(identity)
        self.pieces.append(piece)
        self.size += len(piece)

    def unit(self, char: str | None, text: str, start: int, end: int) -> None:
        if char is None:  # not a valid code point: keep the escape as written
            self.add(text[start:end], start, end, True)
        else:
            self.add(_fold(char), start, end, False)

    def wide(self, text: str, start: int, end: int) -> None:
        run = text[start:end]
        if all(_fold(char) == char for char in set(run)):
            self.add(run, start, end, True)
            return
        kept = start
        for index in range(start, end):
            folded = _fold(text[index])
            if folded != text[index]:
                self.add(text[kept:index], kept, index, True)
                self.add(folded, index, index + 1, False)
                kept = index + 1
        self.add(text[kept:end], kept, end, True)

    def view(self) -> View:
        return View(
            "".join(self.pieces),
            tuple(self.view_starts),
            tuple(self.original_starts),
            tuple(self.original_ends),
            tuple(self.identity),
        )


def needs_view(text: str) -> bool:
    return _TRIGGER.search(text) is not None


def normalized_view(text: str) -> View:
    # Only non-ASCII characters that fold or vanish need visiting; the rest (accents,
    # CJK, emoji) stay inside identity segments. set() runs at C speed.
    changing = frozenset(c for c in set(text) if c > "\x7f" and _fold(c) != c)
    builder = _Builder()
    cursor = 0
    for match in _special_for(changing).finditer(text):
        start, end = match.span()
        builder.add(text[cursor:start], cursor, start, True)
        cursor = end
        kind = match.lastgroup
        assert kind is not None
        if kind == "backslash":
            builder.add(match.group(), start, end, True)
        elif kind == "wide":
            builder.wide(text, start, end)
        elif kind not in ("csi", "control"):
            base = 10 if kind == "decref" else 16
            builder.unit(_codepoint(match.group(kind), base), text, start, end)
    builder.add(text[cursor:], cursor, len(text), True)
    return builder.view()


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
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")
_PEM_HEADER = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_SNIFF_CHARS = 64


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
                line = _CONTINUATION.match(text, end)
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
        # Sniff the start of long runs: images and digests are skipped undecoded.
        sniffed = _raw(run[:_SNIFF_CHARS]) if len(run) > _SNIFF_CHARS else None
        if sniffed is not None and _as_text(sniffed, final=False) is None:
            continue
        if sniffed is None and len(run) > MAX_ENCODED_CHARS:
            continue
        raw = _raw(run)
        decoded = None if raw is None else _as_text(raw, final=True)
        if decoded is None:
            continue
        if not budget.spend(len(decoded)):
            return
        yield start, end, decoded


def _first_name(decoded: str, signatures: Mapping[str, re.Pattern[str]]) -> str | None:
    for name, pattern in signatures.items():
        if pattern.search(decoded):
            return name
    for finding in find_prefixed(decoded):
        return finding.code.removeprefix("secret_")
    return "private_key" if _PEM_HEADER.search(decoded) else None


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
