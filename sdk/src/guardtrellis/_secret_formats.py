"""Vendor-prefixed secret formats, opt-in credential assignments and evasion-resistant views.

Every pattern here is bounded, ASCII-only and anchored on a distinctive prefix or keyword.
Findings carry static codes only; matched text never leaves this module.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass

from .models import Finding

# Private work budgets, independent of a caller's Guard configuration.
MAX_ENCODED_CANDIDATES = 256
MAX_ENCODED_CHARS = 16_384
MAX_DECODED_BYTES = 1_000_000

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
    "google_api_key": re.compile(_B + r"AIza[0-9A-Za-z_\-]{35}" + _E, re.ASCII),
    "gitlab_token": re.compile(
        _B + r"(?:glpat-[0-9A-Za-z_\-]{20,64}|gldt-[0-9A-Za-z_\-]{20,64}|glptt-[0-9a-f]{40})" + _E,
        re.ASCII,
    ),
    "npm_token": re.compile(_B + r"npm_[A-Za-z0-9]{36}" + _E, re.ASCII),
    "pypi_token": re.compile(_B + r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,500}" + _E, re.ASCII),
    "sendgrid_api_key": re.compile(
        _B + r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}" + _E, re.ASCII
    ),
    "twilio_api_key": re.compile(_B + r"SK[0-9a-fA-F]{32}" + _E, re.ASCII),
    "telegram_bot_token": re.compile(
        r"(?<![0-9])[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}" + _E, re.ASCII
    ),
    "digitalocean_token": re.compile(_B + r"do[opr]_v1_[a-f0-9]{64}" + _E, re.ASCII),
    "shopify_token": re.compile(_B + r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}" + _E, re.ASCII),
    "jwt": re.compile(
        _B + r"eyJ[A-Za-z0-9_\-]{10,4000}\.eyJ[A-Za-z0-9_\-]{10,8000}\.[A-Za-z0-9_\-]{10,4000}"
        + _E,
        re.ASCII,
    ),
    "azure_storage_key": re.compile(
        r"(?i:AccountKey)=(?-i:[A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])", re.ASCII
    ),
}

# Keyword-anchored values: higher false-positive risk, so opt-in only.
_PLACEHOLDER = re.compile(
    r"^(?:\$|<|\{|%|\*{3}|x{3}|\.{3}|changeme|change_me|password|secret|example|"
    r"your[_\-]|redacted|null|none|true|false|todo|tbd)",
    re.IGNORECASE | re.ASCII,
)
ASSIGNMENTS = {
    "aws_secret_access_key": re.compile(
        r"(?i:aws_?secret_?access_?key|aws_?secret)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
        re.ASCII,
    ),
    "credential_assignment": re.compile(
        r"(?<![A-Za-z0-9])(?i:password|passwd|pwd|secret|client_?secret|api_?key|apikey|"
        r"access_?token|auth_?token|private_?token)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[^\s\"'`,;]{8,256})",
        re.ASCII,
    ),
    "bearer_token": re.compile(
        r"(?i:bearer)\s+(?P<value>[A-Za-z0-9._~+/\-]{20,4000}=*)(?![A-Za-z0-9._~+/\-=])",
        re.ASCII,
    ),
    "datadog_api_key": re.compile(
        r"(?i:dd_?api_?key|datadog_?api_?key)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[a-f0-9]{32})(?![a-f0-9])",
        re.ASCII,
    ),
}


def find_prefixed(text: str) -> Iterator[Finding]:
    for name, pattern in PREFIXED.items():
        for match in pattern.finditer(text):
            yield Finding(f"secret_{name}", match.start(), match.end())


def find_assignments(text: str) -> Iterator[Finding]:
    for name, pattern in ASSIGNMENTS.items():
        for match in pattern.finditer(text):
            value = match.group("value")
            if _PLACEHOLDER.match(value) or len(set(value)) < 4:
                continue
            yield Finding(f"secret_{name}", match.start("value"), match.end("value"))


# ---------------------------------------------------------------------------
# Normalised view: NFKC per character, Unicode format characters removed and
# JSON \uXXXX escapes decoded, with a map back to original character offsets.
# ---------------------------------------------------------------------------

_JSON_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


@dataclass(frozen=True)
class View:
    text: str
    starts: tuple[int, ...]
    ends: tuple[int, ...]

    def span(self, start: int, end: int) -> tuple[int, int]:
        return self.starts[start], self.ends[end - 1]


def needs_view(text: str) -> bool:
    return not text.isascii() or "\\u" in text or "\\U" in text


def normalized_view(text: str) -> View:
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    index, size = 0, len(text)
    while index < size:
        char, width = text[index], 1
        if char == "\\":
            escape = _JSON_ESCAPE.match(text, index)
            if escape:
                char, width = chr(int(escape.group(1), 16)), 6
        if unicodedata.category(char) == "Cf":
            index += width
            continue
        folded = unicodedata.normalize("NFKC", char) if not char.isascii() else char
        for piece in folded:
            chars.append(piece)
            starts.append(index)
            ends.append(index + width)
        index += width
    return View("".join(chars), tuple(starts), tuple(ends))


# ---------------------------------------------------------------------------
# Bounded base64 decoding: a run that decodes to printable text containing a
# prefixed secret is reported over the whole encoded run.
# ---------------------------------------------------------------------------

_BASE64_RUN = re.compile(
    r"(?<![A-Za-z0-9+/_\-])(?:[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_\-]{24,}={0,2})(?![A-Za-z0-9+/_\-=])"
)
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")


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


def _decode(run: str) -> str | None:
    padded = run + "=" * (-len(run) % 4)
    try:
        if "-" in run or "_" in run:
            raw = base64.urlsafe_b64decode(padded)
        else:
            raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
    return decoded if decoded and printable / len(decoded) > 0.95 else None


def find_encoded(text: str, *, legacy: dict[str, re.Pattern[str]]) -> Iterator[Finding]:
    """Supplementary, bounded best-effort pass over encoded runs.

    Direct detection never depends on it. Runs longer than MAX_ENCODED_CHARS (embedded
    images, archives) are skipped, and decoding stops after MAX_ENCODED_CANDIDATES
    plausible runs or MAX_DECODED_BYTES, so ordinary large files never turn into errors.
    """
    candidates, decoded_total = 0, 0
    for run in _BASE64_RUN.finditer(text):
        if run.end() - run.start() > MAX_ENCODED_CHARS or not _plausible(run.group()):
            continue
        candidates += 1
        if candidates > MAX_ENCODED_CANDIDATES:
            return
        decoded = _decode(run.group())
        if decoded is None:
            continue
        decoded_total += len(decoded)
        if decoded_total > MAX_DECODED_BYTES:
            return
        for name, pattern in (*legacy.items(), *PREFIXED.items()):
            if pattern.search(decoded):
                yield Finding(f"secret_encoded_{name}", run.start(), run.end())
                break
