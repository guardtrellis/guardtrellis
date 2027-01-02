"""Leak search: does a canary appear in some text, in any normalised form?

Each searched text is looked at in several views (as written; JSON, Python, percent and
HTML escapes decoded; NFKC with invisible, format, combining and tag characters folded;
ANSI colour stripped; base64 runs decoded, nested once, as UTF-8, Latin-1 and UTF-16LE;
gzip, zlib, bz2, xz, zip and, where Python has it, zstd data decompressed, two levels deep,
at most ``EXPAND_CAP`` bytes out of each member: see ``expand``),
and in each view for the whole value and for any ``WINDOW`` consecutive characters of a
random part (``WINDOW`` characters, or the whole part when it is shorter), so a value
masked except for a few characters still counts. Escapes are decoded with surrogate pairs
re-joined, so an astral character (a tag character) written as ``\\ud8xx\\udcxx`` is
found too. Findings name where and how a canary was found, never the value itself.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import lzma
import os
import re
import unicodedata
import urllib.parse
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from .canaries import Canary, Secret

WINDOW = 8
BACKSLASH = chr(0x5C)
NGRAM_SET_ABOVE = 2000  # windows: past this, look windows up in a set of the views' n-grams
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
    rounds = 0
    while previous != text and rounds < 4:  # nested escapes (\\\\u005f), a few levels
        previous = text
        text = _ESCAPE.sub(repl, text.replace(BACKSLASH * 2, BACKSLASH))
        rounds += 1
    # JSON writes astral characters as surrogate pairs: join them back into one character.
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


_TAGS = {cp: cp - 0xE0000 for cp in range(0xE0020, 0xE007F)}
_DROP: dict[int, None] | None = None


def _drop_table() -> dict[int, None]:
    """Invisible, format, combining and control characters (tab and newlines kept), and
    variation selectors: built once, then applied with str.translate (in C)."""
    global _DROP
    if _DROP is None:
        table: dict[int, None] = {}
        for cp in range(0x110000):
            if 0xD800 <= cp <= 0xDFFF:
                continue
            if unicodedata.category(chr(cp)) in ("Cf", "Cc", "Mn", "Me") or 0xFE00 <= cp <= 0xFE0F:
                table[cp] = None
        for keep in "\t\n\r":
            table.pop(ord(keep), None)
        _DROP = table
    return _DROP


_drop_table()  # once, at import: every search child forked later shares it


def _fold(text: str) -> str:
    """NFKC, tag characters mapped to ASCII, then invisible/format/combining/control
    characters dropped (tab and newlines kept)."""
    return unicodedata.normalize("NFKC", text.translate(_TAGS)).translate(_drop_table())


MAX_RUN = 64 * 1024
MAX_SQUEEZE = 256 * 1024


def _decoded_runs(text: str) -> Iterator[str]:
    """Each distinct base64-looking run, decoded every way (a run repeated a thousand times,
    as in padded output, is decoded once: the same run decodes the same)."""
    sources = {text}
    if len(text) <= MAX_SQUEEZE:  # wrapped base64: lines joined
        sources.add(re.sub(r"\s+", "", text))
    done: set[str] = set()
    for source in sources:
        for match in _B64_RUN.finditer(source):
            run = match.group(0)
            if len(run) > MAX_RUN or run in done:
                continue
            done.add(run)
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
                    for data in expand(raw):  # base64 of compressed data
                        yield data.decode("utf-8", errors="replace")


# --- Decompression, on one budget per search (e2e review 6, B1) ----------------------------
# A few KB of nested zips can expand to tens of GB, so every byte decompressed during one
# search, at every level, in every member and every base64 run, comes out of one budget,
# and so does every zip member. When it runs out, decompression stops and the search says
# so (``Budget.exhausted``): the scenario's check is incomplete, which fails it where a full
# check is required. ``isolated`` runs a whole search in a child with an address-space
# limit, so even a bug here cannot pressure the machine.

SEARCH_BUDGET = 64 * 1024 * 1024  # bytes decompressed per search, all levels and members
SEARCH_MEMBERS = 256  # zip members per search
EXPAND_DEPTH = 2
CHUNK = 1024 * 1024
SEARCH_MEMORY = 1536 * 1024 * 1024  # address space a search child may add


class Budget:
    def __init__(self, nbytes: int = SEARCH_BUDGET, members: int = SEARCH_MEMBERS):
        self.bytes_left = nbytes
        self.members_left = members
        self.exhausted: list[str] = []

    def take(self, amount: int) -> bool:
        if amount > self.bytes_left:
            self.bytes_left = 0
            self._out(f"the decompression budget ({SEARCH_BUDGET // (1024 * 1024)} MiB per search) ran out")
            return False
        self.bytes_left -= amount
        return True

    def member(self) -> bool:
        if self.members_left <= 0:
            self._out(f"over {SEARCH_MEMBERS} zip members in one search")
            return False
        self.members_left -= 1
        return True

    def _out(self, reason: str) -> None:
        if reason not in self.exhausted:
            self.exhausted.append(reason)


_BUDGET: list[Budget] = []


def current_budget() -> Budget:
    return _BUDGET[-1] if _BUDGET else Budget()


class searching:  # noqa: N801 - used as ``with leaks.searching() as budget``
    """One search's decompression budget, for everything expanded inside the block."""

    def __enter__(self) -> Budget:
        _BUDGET.append(Budget())
        return _BUDGET[-1]

    def __exit__(self, *_: object) -> None:
        _BUDGET.pop()


def _not_compressed() -> tuple[type[BaseException], ...]:
    """What a decompressor raises for bytes that only look compressed. zlib.error, LZMAError
    and ZstdError are not OSError or ValueError, so each is named here."""
    zstd = _zstd()
    return (OSError, ValueError, EOFError, LookupError, zlib.error, lzma.LZMAError) + (
        (zstd.ZstdError,) if zstd is not None and hasattr(zstd, "ZstdError") else ()
    )


def _stream(decompressor: Any, raw: bytes, budget: Budget) -> bytes:
    """Decompress ``raw`` a chunk at a time, each chunk paid for from ``budget``."""
    out = []
    pending = raw
    try:
        while True:
            chunk = decompressor.decompress(pending, CHUNK)
            if chunk:
                if not budget.take(len(chunk)):
                    break
                out.append(chunk)
            if getattr(decompressor, "eof", False):
                break
            if hasattr(decompressor, "needs_input"):  # bz2, lzma, zstd
                if decompressor.needs_input:
                    break
                pending = b""
            else:  # zlib keeps what it did not read
                pending = decompressor.unconsumed_tail
            if not chunk and not pending:
                break
    except _not_compressed():
        # Header matching is speculative. Keep any bytes already decoded and
        # continue searching the other views when this candidate is invalid.
        pass
    return b"".join(out)


def _zstd() -> Any:
    try:
        from compression import zstd  # Python 3.14+

        return zstd
    except ImportError:
        return None


def expand(raw: bytes, depth: int = EXPAND_DEPTH, budget: Budget | None = None) -> list[bytes]:
    """The decompressed contents of compressed data in ``raw`` (gzip, zlib, bz2, xz, zip
    members, zstd) and of compressed data inside those, ``depth`` levels deep, all paid for
    from one ``budget`` (the current search's): a bomb costs at most that much."""
    budget = budget or current_budget()
    if depth <= 0 or len(raw) < 4 or budget.bytes_left <= 0:
        return []
    import bz2

    found: list[bytes] = []
    head = raw[:6]
    if head[:2] == b"\x1f\x8b":
        found.append(_stream(zlib.decompressobj(31), raw, budget))
    elif head[:1] == b"\x78" and (head[0] * 256 + head[1]) % 31 == 0:
        found.append(_stream(zlib.decompressobj(15), raw, budget))
    elif head[:3] == b"BZh":
        found.append(_stream(bz2.BZ2Decompressor(), raw, budget))
    elif head == b"\xfd7zXZ\x00":
        found.append(_stream(lzma.LZMADecompressor(), raw, budget))
    elif head[:4] == b"\x28\xb5\x2f\xfd" and _zstd() is not None:
        found.append(_stream(_zstd().ZstdDecompressor(), raw, budget))
    elif head[:4] == b"PK\x03\x04":
        import io
        import zipfile

        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                for info in archive.infolist():
                    if not budget.member():
                        break
                    found.append(info.filename.encode("utf-8", errors="replace"))
                    data = []
                    with archive.open(info) as member:  # fs-ok: a member of an in-memory zip
                        while True:
                            chunk = member.read(CHUNK)
                            if not chunk or not budget.take(len(chunk)):
                                break
                            data.append(chunk)
                    found.append(b"".join(data))
                    if budget.bytes_left <= 0:
                        break
        except (OSError, ValueError, EOFError, RuntimeError, NotImplementedError, zipfile.BadZipFile):
            pass
    out: list[bytes] = []
    for data in found:
        if data:
            out.append(data)
            out += expand(data, depth - 1, budget)
    return out


def expanded_texts(raw: bytes) -> list[str]:
    """``raw`` as text, then every decompressed layer in it as text (the current search's
    budget)."""
    return [raw.decode("utf-8", errors="replace")] + [data.decode("utf-8", errors="replace") for data in expand(raw)]


def isolated(work: Any) -> tuple[Any, list[str]]:
    """Run ``work()`` in a forked child with an address-space limit and one decompression
    budget; ``(its result, reasons the search was incomplete)``. A child that runs out of
    memory or dies returns ``(None, [reason])``: nothing it saw counts as searched."""
    import pickle
    import resource

    read, write = os.pipe()
    child = os.fork()
    if child == 0:
        code = 0
        try:
            os.close(read)
            size = _address_space()
            if size:
                resource.setrlimit(resource.RLIMIT_AS, (size + SEARCH_MEMORY, size + SEARCH_MEMORY))
            with searching() as budget:
                result = work()
            payload = pickle.dumps((result, budget.exhausted))
        except BaseException as error:  # noqa: BLE001 - reported to the parent, never raised in a fork
            kind = f"{type(error).__module__}.{type(error).__qualname__}"  # a type, never a message
            payload = pickle.dumps((None, [f"the leak search failed ({kind})"]))
            code = 1
        try:
            with os.fdopen(write, "wb") as pipe:
                pipe.write(payload)
        finally:
            os._exit(code)
    os.close(write)
    with os.fdopen(read, "rb") as pipe:
        payload = pipe.read()
    _, status = os.waitpid(child, 0)
    try:
        return pickle.loads(payload)  # noqa: S301 - from our own forked child
    except Exception:  # noqa: BLE001
        return None, [f"the leak search child died (status {status})"]


def _address_space() -> int:
    try:
        with open("/proc/self/status", encoding="ascii") as handle:  # fs-ok: a kernel file
            for line in handle:
                if line.startswith("VmSize:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def views(text: str, depth: int = 2) -> list[str]:
    """Every view of ``text`` the search looks at."""
    base = [text]
    unescaped = _unescape(text)
    base.append(unescaped)
    decoded = html.unescape(urllib.parse.unquote(unescaped))
    base.append(decoded)
    base.append(_ANSI.sub("", decoded))
    found = list(dict.fromkeys(base + [_fold(v) for v in dict.fromkeys(base)]))
    if depth > 0:
        inners = dict.fromkeys(inner for view in list(found) for inner in _decoded_runs(view))
        for inner in inners:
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
    """Every ``WINDOW`` consecutive characters of a random part, or the part itself when
    it is shorter."""
    if len(fragment) <= WINDOW:
        yield fragment
        return
    for start in range(len(fragment) - WINDOW + 1):
        yield fragment[start : start + WINDOW]


class _Seen:
    """The views of some texts, with an n-gram index built on demand for large searches."""

    def __init__(self, views: list[str]):
        self.views = views
        self._grams: set[str] | None = None

    def contains(self, needle: str) -> bool:
        if self._grams is not None and len(needle) == WINDOW:
            return needle in self._grams
        return any(needle in view for view in self.views)

    def index(self) -> None:
        if self._grams is None and sum(len(v) for v in self.views) < 8_000_000:
            grams: set[str] = set()
            for view in self.views:
                grams.update(view[i : i + WINDOW] for i in range(len(view) - WINDOW + 1))
            self._grams = grams


def all_views(texts: Iterable[str]) -> list[str]:
    return [v for text in texts if text for v in views(text)]


def find_secret(secret: Secret, texts: list[str], seen: _Seen | list[str] | None = None) -> str | None:
    """How ``secret`` shows in ``texts`` (``whole``, ``fragment``, ``invisible``), or None.
    ``seen`` is ``all_views(texts)`` (or its index) when the caller already has it."""
    index = seen if isinstance(seen, _Seen) else _Seen(all_views(texts) if seen is None else seen)
    if secret.invisible:
        raw = "".join(texts)
        hidden = set(secret.value)
        if any(char in hidden for char in raw) or any(char in hidden for char in _unescape(raw)):
            return "invisible"
        return None
    if index.contains(secret.value):
        return "whole"
    for fragment in secret.fragments:
        for window in _windows(fragment):
            if index.contains(window):
                return "fragment"
    return None


def search(canary: Canary, where: str, texts: Iterable[str], *, classes: Iterable[str] | None = None) -> list[Leak]:
    """Leaks of ``canary``'s secrets (optionally only those of ``classes``) in ``texts``."""
    texts = [t for t in texts if t]
    wanted = set(classes) if classes is not None else None
    seen = _Seen(all_views(texts))
    windows = sum(max(1, len(f) - WINDOW + 1) for s in canary.secrets for f in s.fragments)
    if windows > NGRAM_SET_ABOVE:
        seen.index()
    leaks = []
    for index, secret in enumerate(canary.secrets):
        if wanted is not None and secret.cls not in wanted:
            continue
        how = find_secret(secret, texts, seen)
        if how:
            leaks.append(Leak(canary.id, index, secret.cls, where, how))
    return leaks
