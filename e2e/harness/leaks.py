"""Leak search: does a canary appear in some text, in any normalised form?

Each searched text is looked at in several views (as written; JSON, Python, percent and
HTML escapes decoded; NFKC with invisible, format, combining and tag characters folded;
ANSI colour stripped; base64 runs decoded, nested once, as UTF-8, Latin-1 and UTF-16LE),
and in each view for the whole value and for any ``WINDOW`` consecutive characters of a
random part, so a value masked except for a tail still counts. Findings name where and how
a canary was found, never the value itself.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import re
import unicodedata
import urllib.parse
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from .canaries import Canary, Secret

WINDOW = 12
_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def _unescape(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        digits = next(g for g in match.groups() if g)
        try:
            return chr(int(digits, 16))
        except (ValueError, OverflowError):
            return match.group(0)

    previous = None
    while previous != text:  # \\u005f nested escapes, a few levels
        previous = text
        text = _ESCAPE.sub(repl, text)
    return text


def _fold(text: str) -> str:
    """NFKC, tag characters mapped to ASCII, then invisible/format/combining/control
    characters dropped (tab and newlines kept)."""
    text = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)
    text = unicodedata.normalize("NFKC", text)
    kept = []
    for char in text:
        category = unicodedata.category(char)
        if char in "\t\n\r":
            kept.append(char)
        elif category in ("Cf", "Cc", "Mn", "Me") or 0xFE00 <= ord(char) <= 0xFE0F:
            continue
        else:
            kept.append(char)
    return "".join(kept)


MAX_RUN = 64 * 1024
MAX_SQUEEZE = 256 * 1024


def _decoded_runs(text: str) -> Iterator[str]:
    sources = {text}
    if len(text) <= MAX_SQUEEZE:  # wrapped base64: lines joined
        sources.add(re.sub(r"\s+", "", text))
    for source in sources:
        for match in _B64_RUN.finditer(source):
            run = match.group(0)
            if len(run) > MAX_RUN:
                continue
            for offset in range(4):
                chunk = run[offset:]
                chunk = chunk[: len(chunk) - len(chunk) % 4] if not chunk.endswith("=") else chunk
                for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        raw = decoder(chunk + "=" * (-len(chunk) % 4))
                    except (binascii.Error, ValueError):
                        continue
                    if len(raw) < 8:
                        continue
                    yield raw.decode("latin-1")
                    yield raw.decode("utf-8", errors="ignore")
                    yield raw.decode("utf-16-le", errors="ignore")


def views(text: str, depth: int = 2) -> list[str]:
    """Every view of ``text`` the search looks at."""
    base = [text]
    unescaped = _unescape(text)
    base.append(unescaped)
    decoded = html.unescape(urllib.parse.unquote(unescaped))
    base.append(decoded)
    base.append(_ANSI.sub("", decoded))
    found = list(dict.fromkeys(base + [_fold(v) for v in base]))
    if depth > 0:
        for view in list(found):
            for inner in _decoded_runs(view):
                found.extend(views(inner, depth - 1))
    return list(dict.fromkeys(found))


def flatten(value: Any) -> Iterator[str]:
    """Every string inside a JSON-like value, plus its compact JSON form."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, bytes):
        yield value.decode("utf-8", errors="replace")
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from flatten(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from flatten(item)
    elif value is not None:
        yield str(value)
    if isinstance(value, (dict, list)):
        yield json.dumps(value, ensure_ascii=True)


@dataclass(frozen=True)
class Leak:
    canary: str  # canary id
    secret_index: int
    cls: str
    where: str
    how: str  # "whole", "fragment", "invisible"

    def __str__(self) -> str:
        return f"{self.canary}[{self.secret_index}] ({self.cls}) found {self.how} in {self.where}"


def summary(found: list[Leak]) -> list[str]:
    """Leaks grouped by place, class and kind, with counts: one line per group."""
    groups: dict[tuple[str, str, str, str], int] = {}
    for leak in found:
        key = (leak.canary, leak.where, leak.cls, leak.how)
        groups[key] = groups.get(key, 0) + 1
    return [
        f"{canary} ({cls}) found {how} in {where}" + (f" x{count}" if count > 1 else "")
        for (canary, where, cls, how), count in groups.items()
    ]


def _windows(fragment: str) -> Iterator[str]:
    if len(fragment) <= WINDOW:
        yield fragment
        return
    for start in range(len(fragment) - WINDOW + 1):
        yield fragment[start : start + WINDOW]


def all_views(texts: Iterable[str]) -> list[str]:
    return [v for text in texts if text for v in views(text)]


def find_secret(secret: Secret, texts: list[str], seen: list[str] | None = None) -> str | None:
    """How ``secret`` shows in ``texts`` (``whole``, ``fragment``, ``invisible``), or None.
    ``seen`` is ``all_views(texts)`` when the caller already has it."""
    seen = all_views(texts) if seen is None else seen
    if secret.invisible:
        raw = "".join(texts)
        hidden = set(secret.value)
        if any(char in hidden for char in raw) or any(char in hidden for char in _unescape(raw)):
            return "invisible"
        return None
    for view in seen:
        if secret.value in view:
            return "whole"
    for fragment in secret.fragments:
        for window in _windows(fragment):
            if any(window in view for view in seen):
                return "fragment"
    return None


def search(canary: Canary, where: str, texts: Iterable[str], *, classes: Iterable[str] | None = None) -> list[Leak]:
    """Leaks of ``canary``'s secrets (optionally only those of ``classes``) in ``texts``."""
    texts = [t for t in texts if t]
    wanted = set(classes) if classes is not None else None
    seen = all_views(texts)
    leaks = []
    for index, secret in enumerate(canary.secrets):
        if wanted is not None and secret.cls not in wanted:
            continue
        how = find_secret(secret, texts, seen)
        if how:
            leaks.append(Leak(canary.id, index, secret.cls, where, how))
    return leaks
