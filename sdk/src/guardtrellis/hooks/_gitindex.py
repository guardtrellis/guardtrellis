"""Whether paths are tracked, read from the repository's index file; git is never run.

Self-protection asks this about host config files in the agent's own repository. git
obeys that repository's ``.git/config``, so running git there (even ``ls-files``) would run
whatever ``core.fsmonitor`` or hook the agent planted, from inside GuardTrellis's hook and
past the host's approval prompts. Reading the index runs nothing.

Read: index versions 2, 3 and 4 (path-prefix compression), SHA-1 and SHA-256 object names,
extended flags (intent-to-add, skip-worktree), conflict stages, sparse directory entries,
a split index merged with its shared index, and a ``.git`` file (linked worktrees,
submodules). Entries are read exactly as git's create_from_disk reads them, and an offset
table (IEOT) git could read them by is checked too (review 4, S1). The answer for a path
is ``True`` or ``False`` only when the index says so plainly; ``None`` (unknown, which
callers treat as both) for a split index git could not merge, an unknown version or object
format, a malformed, truncated or oversized file, a ``.git`` that leads nowhere readable,
or a name that matches only when case is ignored.

The agent can write the index (``cp crafted .git/index`` is an ordinary command), so the
reader is linear in the file and bounded (int-fix 1 review, B1): one pass answers every
path and keeps only the previous entry's path, and a cap (file size, entries, path length,
varint length, extensions) ends it. Anything else that goes wrong, running out of memory
included, is unknown too. Files are opened without blocking, so a FIFO is refused, never
waited on. Like git when it reads an index, the trailing checksum is not verified.
"""

from __future__ import annotations

import functools
import hashlib
import os
import re
import stat
import struct
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

__all__ = [
    "ABSENT",
    "COVERED",
    "FILE",
    "MAX_ENTRIES",
    "MAX_INDEX_BYTES",
    "MAX_PATH_BYTES",
    "git_dir",
    "object_format",
    "Report",
    "refused",
    "report",
    "states",
    "tracked",
    "tracked_paths",
    "worktree_differs",
]

MAX_INDEX_BYTES = 64 << 20  # past this the answers are unknown; refused entries are still read
_BACKSTOP_BYTES = 1 << 30  # past this the index is not read at all: unknown
_CHUNK = 1 << 20
_NAME_KEEP = 64 << 10  # the bytes of a name that are judged: no system takes a longer path
MAX_ENTRIES = 1 << 21
MAX_PATH_BYTES = 4096
_MAX_EXTENSIONS = 64
_MAX_VARINT_BYTES = 10  # git's decoder gives up once the value would pass 64 bits
_MAX_POINTER_BYTES = 4096
_HEADER = struct.Struct(">4sII")
_EXTENSION = struct.Struct(">4sI")
_STAT_BYTES = 40  # ctime, mtime (seconds and nanoseconds), dev, ino, mode, uid, gid, size
_MODE = struct.Struct(">I")
_FLAGS = struct.Struct(">H")
_EXTENDED = 0x4000
_KNOWN_EXTENDED = 0x6000  # intent-to-add and skip-worktree: the extended flags git reads
_NAME_MASK = 0x0FFF
_DIRECTORY = 0o040000
_SLASH = 0x2F


class _Malformed(Exception):
    """The index cannot be read as git writes it ("malformed"), passes a cap ("too_large"),
    or holds an entry git itself would refuse to check out ("refused")."""

    def __init__(self, kind: str = "malformed") -> None:
        super().__init__(kind)
        self.kind = kind


def _read(path: str, limit: int) -> bytes | None:
    """At most ``limit`` bytes of a regular file; None if missing, not one, or too big.
    Opened without blocking: a FIFO in its place is refused, never waited on."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    chunks: list[bytes] = []
    size = 0
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        while size <= limit:
            chunk = os.read(descriptor, min(1 << 20, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    return b"".join(chunks) if size <= limit else None


def git_dir(root: str) -> str | None:
    """The git directory of the work tree at ``root``: ``.git`` itself, or where a ``.git``
    file (``gitdir: <path>``) points."""
    dotgit = os.path.join(root, ".git")
    if os.path.isdir(dotgit):
        return dotgit
    data = _read(dotgit, _MAX_POINTER_BYTES)
    if data is None:
        return None
    first = data.decode("utf-8", "replace").splitlines()[:1]
    if not first or not first[0].startswith("gitdir:"):
        return None
    target = first[0][len("gitdir:") :].strip()
    target = target if os.path.isabs(target) else os.path.join(root, target)
    target = os.path.normpath(target)
    return target if os.path.isdir(target) else None


def _config_value(raw: bytes) -> bytes:
    """A git config value: quotes removed, a backslash escape kept as the escaped byte, a
    comment (``#`` or ``;`` outside quotes) dropped."""
    out = bytearray()
    quoted = False
    index = 0
    while index < len(raw):
        char = raw[index]
        if char == 0x22:  # "
            quoted = not quoted
        elif char == 0x5C and index + 1 < len(raw):  # backslash
            index += 1
            out.append(raw[index])
        elif not quoted and char in (0x23, 0x3B):  # # or ;
            break
        else:
            out.append(char)
        index += 1
    return bytes(out).strip()


def object_format(config: bytes) -> int | None:
    """The object name size a repository config sets with ``objectFormat`` in its
    ``[extensions]`` section: 20 (SHA-1, also when unset) or 32 (SHA-256); None for any
    other value. Only that section counts, and a quoted value reads as git reads it (int-fix 1
    review, N5)."""
    size: int | None = 20
    section = b""
    for raw in config.splitlines():
        line = raw.strip()
        if line.startswith(b"["):
            end = line.find(b"]")
            if end < 0:
                return None
            section = line[1:end].strip().lower()  # a subsection keeps its quotes: no match
            line = line[end + 1 :].strip()
        if not line or line[:1] in (b"#", b";") or section != b"extensions":
            continue
        key, separator, value = line.partition(b"=")
        if key.strip().lower() != b"objectformat":
            continue
        name = _config_value(value).lower() if separator else b""
        size = {b"sha1": 20, b"sha256": 32}.get(name)
    return size


def _hash_size(gitdir: str) -> int | None:
    """The object name size from the repository's config; a linked worktree keeps that
    config in the common directory (``commondir``)."""
    common = gitdir
    pointer = _read(os.path.join(gitdir, "commondir"), _MAX_POINTER_BYTES)
    if pointer is not None:
        target = pointer.decode("utf-8", "replace").strip()
        common = os.path.normpath(target if os.path.isabs(target) else os.path.join(gitdir, target))
    config = os.path.join(common, "config")
    data = _read(config, 1 << 20)
    if data is None:
        return None if os.path.lexists(config) else 20
    return object_format(data)


# Code points HFS+ ignores in a name (git's is_hfs_dotgit), so ".g\u200cit" is ".git" there.
_HFS_IGNORED = dict.fromkeys(
    [0x200C, 0x200D, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x206A, 0x2070), 0xFEFF]
)
_SHORT_NAME = re.compile(r"^([^~]{1,6})~[0-9]+(?:\.[^.]{0,3})?$")  # NTFS 8.3, as CLAUDE~1
# Any of these in an entry's path sends it the slow way: a component git refuses, or a
# spelling that may name another file on some file system.
_SUSPECT = re.compile(rb"\\|[Gg][Ii][Tt]|[\x80-\xff]")
_MAX_COMPONENT = 255  # NAME_MAX on Linux; NTFS, APFS and HFS+ take no longer names
_WINDOWS = os.name == "nt"  # git refuses a backslash in a path only there
_DOT_PART = re.compile(rb"(?:^|/)\.{1,2}(?:/|$)")  # a "." or ".." component
_QUICK = re.compile(rb"^[/.]|/[/.]|/$|[\\\x80-\xff]|[Gg][Ii][Tt]")  # worth a closer look
_LONG_PART = re.compile(rb"[^/]{256}")  # a component longer than _MAX_COMPONENT bytes

FILE, COVERED, ABSENT = "file", "covered", "absent"
State = str | None


@functools.lru_cache(maxsize=4096)
def _component(name: str) -> str:
    """A path component as case-insensitive, normalising file systems see it: case folded,
    NFC, HFS+-ignorable code points dropped, an NTFS stream suffix (``:...``) and trailing
    dots and spaces removed."""
    if name.isascii():
        folded = name.lower()  # casefold and NFC change nothing more in ASCII (review 4, N2)
    else:
        folded = unicodedata.normalize("NFC", name.translate(_HFS_IGNORED).casefold())
    return folded.split(":", 1)[0].rstrip(" .") or folded


def _judge(
    path: bytes | bytearray, mode: int, start: int = 0, end: int | None = None
) -> str | None:
    """None for an entry path git checks out as it reads; "refused" for one git's
    verify_path refuses: a leading ``/``, an empty, ``.`` or ``..`` component, a ``.git``
    component in any spelling NTFS or HFS+ treats as one, and on Windows a backslash;
    "too_large" for a component over 255 bytes (no file system takes it), which only makes
    the index unknown. Only a sparse directory entry ends with ``/``; "malformed" if not.

    Only the components from the one holding ``start`` on are read: an index v4 entry
    changes the previous path from there, and the components before were read with it. So
    the work per entry is bounded by what the entry itself adds, plus one component.
    ``end``, if given, ends the path there (git's path ends at a NUL in the name)."""
    if end is None:
        end = len(path)
    if mode & 0o170000 == _DIRECTORY:
        if path[end - 1 : end] != b"/":
            return "malformed"
        end -= 1
    if start:
        start = min(start, end)
        begin = path.rfind(b"/", max(0, start - _MAX_COMPONENT - 1), start) + 1
        if begin == 0 and start > _MAX_COMPONENT:
            return "too_large"  # the component the change falls in is longer than any takes
        region = path[begin:end]
    else:
        region = path if end == len(path) else path[:end]
    if region and len(region) <= _MAX_COMPONENT and not _QUICK.search(region):
        return None  # nearly every entry: nothing git could refuse
    if not region or region[:1] == b"/" or region[-1:] == b"/" or b"//" in region:
        return "refused"  # an empty component
    if (region[:1] == b"." or b"/." in region) and _DOT_PART.search(region):
        return "refused"
    if len(region) > _MAX_COMPONENT and _LONG_PART.search(region):
        return "too_large"
    if not _SUSPECT.search(region):
        return None
    if _WINDOWS and b"\\" in region:
        return "refused"
    parts = bytes(region).decode("utf-8", "surrogateescape").split("/")
    return "refused" if any(_component(part) in (".git", "git~1") for part in parts) else None


def _same_name(entry: str, wanted: str) -> bool:
    """Whether two components name the same file on a case-insensitive, normalising file
    system, an 8.3 short name included (``CLAUDE~1`` for ``.claude``)."""
    if _component(entry) == _component(wanted):
        return True
    short = _SHORT_NAME.match(entry)
    if short is None:
        return False
    stem = wanted.lstrip(".").replace(" ", "").upper()
    return bool(stem) and stem.startswith(short.group(1).upper())


# Entries whose first component is a wanted path's in some spelling are compared with it
# component by component, at Python speed. Past this many such entries for one wanted path,
# that path is unknown: no real repository keeps 50,000 files under .claude, .codex or
# .github, and a crafted index no longer costs seconds (review 4, N2).
_SPELLING_BUDGET = 50_000


class _Answers:
    """What the entries say about each wanted path, gathered in one pass:
    - FILE: an entry for exactly that path, a file, symlink or submodule;
    - COVERED: no such entry, but one below it (the path is a directory in the index) or a
      sparse directory entry over it; ``git clean`` still removes the file;
    - None: an entry names it only in another spelling (case, Unicode, NTFS forms), or
      both of the above, so the index cannot say;
    - ABSENT: none of these.
    Per entry the work is bounded by the wanted paths' lengths, never by the entry's."""

    def __init__(self, wanted: Iterable[str]) -> None:
        self.names: dict[bytes, str] = {}
        for relative in wanted:
            name = relative.replace(os.sep, "/").strip("/").encode("utf-8", "surrogateescape")
            self.names.setdefault(name, relative)
        self.parts = {
            name: name.decode("utf-8", "surrogateescape").split("/") for name in self.names
        }
        self.leads = {name[:1] for name in self.names}
        self.firsts: set[bytes] = set()
        for parts in self.parts.values():
            head = parts[0].encode("utf-8", "surrogateescape")
            self.firsts.update({head[:1].lower(), head.lstrip(b".")[:1].lower()})
        self.heads: dict[str, list[bytes]] = {}  # folded first component -> names
        for name, parts in self.parts.items():
            self.heads.setdefault(_component(parts[0]), []).append(name)
        self.depth = max((len(parts) for parts in self.parts.values()), default=0)
        self.lengths = {len(name) for name in self.names}
        self.file: set[bytes] = set()
        self.covered: set[bytes] = set()
        self.ambiguous: set[bytes] = set()
        self.compared: dict[bytes, int] = {}  # per name, entries compared: _SPELLING_BUDGET
        self.ids: dict[bytes, bytes] = {}  # a FILE path's stage-0 object id
        self.conflicted: set[bytes] = set()

    def done(self) -> bool:
        return len(self.file) == len(self.names)

    def see(self, path: bytes | bytearray, mode: int, oid: bytes = b"", stage: int = 0) -> None:
        length = len(path)
        directory = mode & 0o170000 == _DIRECTORY
        if length in self.lengths and not directory:
            exact = bytes(path)
            if exact in self.names:
                self.file.add(exact)
                if stage:
                    self.conflicted.add(exact)
                else:
                    self.ids[exact] = oid
        lead = bytes(path[:1])
        if lead in self.leads:
            for name in self.names:
                size = len(name)
                if length > size and path[size] == _SLASH and path.startswith(name):
                    self.covered.add(name)  # entries below it, or a sparse entry for it
                elif directory and length < size and path.endswith(b"/"):
                    if name.startswith(bytes(path)):
                        self.covered.add(name)  # under a sparse directory entry
        if lead.lower() in self.firsts or lead >= b"\x80":
            self._spellings(path)

    def _spellings(self, path: bytes | bytearray) -> None:
        """An entry that names a wanted path, or a directory over it, in another spelling.
        Reads at most as many components as the deepest wanted path, each at most 255
        bytes (longer ones were refused), and only for the wanted paths whose first
        component the entry's could be and that are not already known to be ambiguous:
        an index crafted from variants costs one lookup per entry (review 4, N2)."""
        slash = path.find(b"/", 0, _MAX_COMPONENT + 1)
        stop = slash if slash >= 0 else min(len(path), _MAX_COMPONENT)
        first = bytes(path[:stop]).decode("utf-8", "surrogateescape")
        if _SHORT_NAME.match(first) is None:
            folded = _component(first)
            names = [n for n in self.heads.get(folded, ()) if n not in self.ambiguous]
        else:
            names = [
                n
                for n in self.names
                if n not in self.ambiguous and _same_name(first, self.parts[n][0])
            ]
        if not names:
            return
        for name in names:
            self.compared[name] = self.compared.get(name, 0) + 1
            if self.compared[name] > _SPELLING_BUDGET:
                self.ambiguous.add(name)  # a crafted index: this path is unknown
        names = [n for n in names if n not in self.ambiguous]
        if not names:
            return
        entry = [first]
        position = slash + 1
        for _ in range(self.depth - 1):
            if slash < 0:
                break
            slash = path.find(b"/", position, position + _MAX_COMPONENT + 1)
            stop = slash if slash >= 0 else min(len(path), position + _MAX_COMPONENT)
            part = bytes(path[position:stop]).decode("utf-8", "surrogateescape")
            if part:
                entry.append(part)
            position = slash + 1
        for name in names:
            parts = self.parts[name]
            if len(entry) < len(parts):
                continue
            pairs = list(zip(entry[1:], parts[1:], strict=False))  # entry is the longer
            differs = first != parts[0] or any(e != w for e, w in pairs)
            if differs and all(_same_name(e, w) for e, w in pairs):
                self.ambiguous.add(name)

    def absorb(self, other: _Answers) -> None:
        """Adds what a split index's merged shared index says to what its own named
        entries say: git adds the latter to the former. A path both name is unknown."""
        self.ambiguous |= other.ambiguous | (self.file & other.file)
        self.file |= other.file
        self.covered |= other.covered
        self.conflicted |= other.conflicted
        for name, oid in other.ids.items():
            self.ids.setdefault(name, oid)

    def result(self, unknown: bool) -> dict[str, State]:
        out: dict[str, State] = {}
        for name, relative in self.names.items():
            if name in self.ambiguous or (name in self.file and name in self.covered):
                out[relative] = None
            elif name in self.file:
                out[relative] = FILE
            elif unknown:
                out[relative] = None
            elif name in self.covered:
                out[relative] = COVERED
            else:
                out[relative] = ABSENT
        return out


class _Stream:
    """An index file read front to back in chunks from ``start``, as git reads it whole:
    linear time, and memory bounded by about two chunks plus one judged name
    (_NAME_KEEP)."""

    def __init__(self, descriptor: int, size: int, start: int = 0) -> None:
        os.lseek(descriptor, start, os.SEEK_SET)
        self.descriptor = descriptor
        self.size = size
        self.data = b""
        self.pos = 0
        self.base = start  # the file offset of data[0]

    @property
    def offset(self) -> int:
        return self.base + self.pos

    def have(self, count: int) -> bool:
        """Whether ``count`` more bytes are there, reading on as needed."""
        if self.pos + count <= len(self.data):
            return True
        chunks = [self.data[self.pos :]]
        total = len(chunks[0])
        while total < count:
            chunk = os.read(self.descriptor, max(_CHUNK, count - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        self.base += self.pos
        self.data = b"".join(chunks)
        self.pos = 0
        return count <= len(self.data)

    def take(self, count: int) -> bytes:
        if not self.have(count):
            raise _Malformed
        out = self.data[self.pos : self.pos + count]
        self.pos += count
        return out

    def head(self, count: int) -> bytes:
        """The next ``count`` bytes, of which only the first _NAME_KEEP + 1 are kept."""
        kept = self.take(min(count, _NAME_KEEP + 1))
        self.skip(count - len(kept))
        return kept

    def skip(self, count: int) -> None:
        while count > 0:
            step = min(count, _CHUNK)
            if not self.have(step):
                raise _Malformed
            self.pos += step
            count -= step

    def name(self) -> tuple[bytes, int]:
        """A NUL-terminated name, as git reads it (strlen): its first _NAME_KEEP bytes and
        its length. The NUL is consumed."""
        head = b""
        length = 0
        while True:
            stop = self.data.find(b"\0", self.pos)
            piece = self.data[self.pos : stop if stop >= 0 else len(self.data)]
            if len(head) < _NAME_KEEP:
                head += piece[: _NAME_KEEP - len(head)]
            length += len(piece)
            if stop >= 0:
                self.pos = stop + 1
                return head, length
            self.pos = len(self.data)
            if not self.have(1):
                raise _Malformed

    def varint(self) -> int:
        """git's decode_varint (index v4 path prefixes): on overflow, past 57 bits before
        a shift, git returns 0 and consumes nothing, so the bytes start the name."""
        self.have(_MAX_VARINT_BYTES)
        data, at = self.data, self.pos
        if at >= len(data):
            raise _Malformed
        byte = data[at]
        value = byte & 0x7F
        used = 1
        while byte & 0x80:
            value += 1
            if value >> 57:
                return 0
            if at + used >= len(data):
                raise _Malformed
            byte = data[at + used]
            used += 1
            value = (value << 7) + (byte & 0x7F)
        self.pos += used
        return value


def _whole_components(head: bytes | bytearray, length: int) -> bytes | bytearray:
    """``head`` cut back to its last complete component when the name was longer."""
    if length <= len(head):
        return head
    cut = head.rfind(b"/")
    return head[: cut + 1] if cut >= 0 else b""


# visit(position, name, length, odd, kind, mode, oid, stage) -> stop
_Visit = Callable[[int, "bytes | bytearray", int, bool, "str | None", int, bytes, int], bool]


def _entries(
    stream: _Stream,
    version: int,
    hash_size: int,
    count: int,
    visit: _Visit,
    starts: dict[int, int] | None = None,
) -> bool | None:
    """Reads ``count`` entries from where ``stream`` stands, exactly as git's
    create_from_disk does, and calls ``visit`` for each; returns True if ``visit`` asked
    to stop, None if an entry of ``starts`` (position -> offset of an offset table's
    block) was not where the table says or would read otherwise there, else False. As git:
    - v2 and v3: the length field gives the name (0xFFF: up to the NUL), git copies one
      byte more, and the padding after it is skipped whatever it holds; the extended
      flags are read in any version, and unknown ones make git give up;
    - v4: the strip count of the first entry is ignored, the length field (unless 0xFFF)
      decides how many bytes follow the copied prefix, and a varint that overflows is 0
      and consumes nothing.
    The path git writes is git's copy of the name up to its first NUL: that is what is
    judged (``kind``); ``odd`` says it is not the name the index compares (``length``
    bytes), which git never writes, and then ``name`` is empty. A path git refuses raises
    _Malformed("refused"). The work per entry is bounded by its own bytes plus one
    component: only what changed is judged, and nothing kept is copied."""
    fixed = _STAT_BYTES + hash_size + _FLAGS.size
    previous = bytearray()  # v4: the previous name's first _NAME_KEEP bytes...
    previous_length = -1  # ...its length; -1: none, at the start of a block...
    nul_at = -1  # ...and where its first NUL is, if it holds one
    aligned: bool | None = False
    for position in range(count):
        if not stream.have(fixed + _FLAGS.size):
            raise _Malformed
        data, at = stream.data, stream.pos
        block = starts is not None and position in starts
        if block and starts[position] != stream.offset:  # type: ignore[index]
            aligned = None
        (mode,) = _MODE.unpack_from(data, at + 24)
        oid = data[at + _STAT_BYTES : at + _STAT_BYTES + hash_size]
        (flags,) = _FLAGS.unpack_from(data, at + fixed - _FLAGS.size)
        head_size = fixed
        if flags & _EXTENDED:
            (extended,) = _FLAGS.unpack_from(data, at + fixed)
            if extended & ~_KNOWN_EXTENDED:
                raise _Malformed  # "unknown index entry format": git reads nothing
            head_size += _FLAGS.size
        stream.pos += head_size
        length = flags & _NAME_MASK
        changed = 0  # where this name starts to differ from the previous one
        terminator = 0  # the byte git copies after the name
        name: bytes | bytearray
        if version == 4:
            strip = stream.varint()
            if previous_length < 0:
                copy = 0
            elif strip > previous_length:
                raise _Malformed
            else:
                copy = previous_length - strip
            if block and copy:
                aligned = None  # a block's first name stands alone when git reads blocks
            added: bytes = b""
            if length == _NAME_MASK:
                added, added_length = stream.name()
                length = copy + added_length
            elif length + 1 < copy:
                raise _Malformed  # git would copy a negative size and fail
            elif length + 1 == copy:  # the previous name's first bytes, and the next one
                terminator = previous[length] if length < len(previous) else 0
                copy = length
            else:
                tail = stream.head(length + 1 - copy)
                if len(tail) == length + 1 - copy:
                    added, terminator = tail[:-1], tail[-1]
                else:
                    added = tail  # longer than is kept
            del previous[copy:]
            changed = len(previous)
            if not 0 <= nul_at < copy:
                found = added.find(b"\0") if changed == copy else -1
                nul_at = copy + found if found >= 0 else -1
            if changed == copy:
                previous += added[: _NAME_KEEP - changed]
            previous_length = length
            name = previous
        elif length == _NAME_MASK:
            name, length = stream.name()
            stream.skip(((head_size + length + 8) & ~7) - (head_size + length + 1))
            nul_at = name.find(b"\0")
        else:
            rest = ((head_size + length + 8) & ~7) - head_size  # the name and its padding
            if not stream.have(rest):
                raise _Malformed
            data, at = stream.data, stream.pos
            name = data[at : at + length]
            terminator = data[at + length]
            stream.pos += rest
            nul_at = name.find(b"\0")
        kept = len(name)
        if nul_at >= 0:
            odd, end = True, nul_at
        elif length <= kept:
            odd, end = bool(terminator), length
        else:  # longer than is kept: up to its last whole component
            odd = False
            end = name.rfind(b"/", max(0, changed - _MAX_COMPONENT - 1)) + 1
        kind = _judge(name, mode, min(changed, end) if changed else 0, end) if end else None
        if terminator and kind != "refused" and nul_at < 0 and length <= kept:
            # Nothing ends git's copy: its last component runs on with that byte (taken as
            # if zeros followed).
            last = name.rfind(b"/", max(0, length - _MAX_COMPONENT - 1), length) + 1
            if _judge(bytes(name[last:length]) + bytes((terminator,)), 0) == "refused":
                kind = "refused"
        if kind == "refused":
            raise _Malformed("refused")
        if visit(position, b"" if odd else name, length, odd, kind, mode, oid, (flags >> 12) & 3):
            return True
    return aligned


def _ewah(data: bytes, at: int) -> tuple[int, Iterator[int]]:
    """The EWAH bitmap at ``at`` as git's ewah_read_mmap reads it: the offset after it,
    and its set bits in ascending order as ewah_each_bit yields them (lazily: a run can
    cover 2**38 bits). Literal words past the buffer, which git would read anyway, raise
    _Malformed when they are reached."""
    if len(data) - at < 8:
        raise _Malformed
    _bits, words = struct.unpack_from(">II", data, at)
    at += 8
    if len(data) - at < words * 8 + 4:
        raise _Malformed
    view = memoryview(data)[at : at + words * 8]

    def bits() -> Iterator[int]:
        position = pointer = 0
        while pointer < words:
            (word,) = struct.unpack_from(">Q", view, pointer * 8)
            running = ((word >> 1) & 0xFFFFFFFF) * 64
            if word & 1:
                yield from range(position, position + running)
            position += running
            pointer += 1
            for _ in range(word >> 33):
                if pointer >= words:
                    raise _Malformed
                (literal,) = struct.unpack_from(">Q", view, pointer * 8)
                while literal:
                    low = literal & -literal
                    yield position + low.bit_length() - 1
                    literal ^= low
                position += 64
                pointer += 1

    return at + words * 8 + 4, bits()  # the last 4 bytes: git's rlw, unused in reading


_DELETED = (-1, b"", -1)


class _Merge:
    """A split index's link extension applied to its shared index entry by entry, as
    git's merge_base_index does (review 4, N3): an entry marked in the replace bitmap
    takes the mode, object and stage of the split index's next nameless entry, and one
    marked in the delete bitmap is dropped. Whatever git would die on sets ``broken``."""

    def __init__(self, link: bytes, replacements: bytes, record: int) -> None:
        at, self.delete = _ewah(link, 0)
        at, self.replace = _ewah(link, at)
        if at != len(link):
            raise _Malformed  # "garbage at the end of link extension"
        self.broken = False
        self.replacements = replacements
        self.record = record
        self.used = 0
        self.next_delete = self._next(self.delete)
        self.next_replace = self._next(self.replace)

    def _next(self, bits: Iterator[int]) -> int | None:
        try:
            return next(bits, None)
        except _Malformed:
            self.broken = True
            return None

    def entry(self, position: int) -> tuple[int, bytes, int] | None:
        """The (mode, object, stage) that replaces this entry's, _DELETED, or None."""
        change = None
        if self.next_replace == position:
            at = self.used * self.record
            if at >= len(self.replacements):
                self.broken = True  # "too many replacements"
            else:
                mode, stage = struct.unpack_from(">IB", self.replacements, at)
                change = (mode, self.replacements[at + 5 : at + self.record], stage)
            self.used += 1
            self.next_replace = self._next(self.replace)
        if self.next_delete == position:
            change = _DELETED
            self.next_delete = self._next(self.delete)
        return change

    def complete(self) -> bool:
        """Whether git merged without dying: no marked position past the shared index,
        and every nameless entry of the split index used as a replacement."""
        return (
            not self.broken
            and self.next_replace is None
            and self.next_delete is None
            and self.used * self.record == len(self.replacements)
        )


@dataclass
class _Scanned:
    shared: bytes | None = None  # a split index's shared index object id
    link: bytes = b""  # the rest of its link extension: the delete and replace bitmaps
    replacements: bytearray = field(default_factory=bytearray)  # nameless entries
    named: int = 0
    unnamed: int = 0
    trailer: bytes = b""  # the last hash_size bytes: what git takes as the file's id
    version: int = 0
    count: int = 0
    diverged: bool = False  # git, reading an offset table's blocks, would read otherwise
    problem: str | None = None  # why the answers are unknown: "too_large" or "malformed"


def _scan(
    stream: _Stream,
    hash_size: int,
    answers: _Answers,
    *,
    whole: bool,
    merge: _Merge | None = None,
    starts: dict[int, int] | None = None,
) -> _Scanned:
    """Read every entry as git reads it (``_entries``), into ``answers``, and return what
    was found. No cap stops the reading: an entry git would refuse raises
    _Malformed("refused") wherever it is (review 4, S1).
    Past the answers' caps (file size, entries, path length) or after an anomaly git
    tolerates, the answers are unknown and the scan goes on. A file git cannot read (a
    bad header, more entries than it holds) raises _Malformed: git reads nothing from it.
    Unless ``whole``, stops once every wanted path has its own entry. ``merge`` applies a
    split index's link extension to this, its shared index; ``starts`` are an offset
    table's blocks, which must fall where this reading puts them."""
    signature, version, count = _HEADER.unpack(stream.take(_HEADER.size))
    if signature != b"DIRC" or version not in (2, 3, 4):
        raise _Malformed
    out = _Scanned(version=version, count=count)
    if count > MAX_ENTRIES or stream.size > MAX_INDEX_BYTES:
        out.problem = "too_large"
    fixed = _STAT_BYTES + hash_size + _FLAGS.size
    if count > (stream.size - _HEADER.size - hash_size) // (fixed + 1):
        raise _Malformed  # more entries than the file could hold: git reads none

    def visit(
        position: int,
        path: bytes | bytearray,
        length: int,
        odd: bool,
        kind: str | None,
        mode: int,
        oid: bytes,
        stage: int,
    ) -> bool:
        if not length:
            # A split index's replacements: git takes them first, then the named entries.
            if out.named or merge is not None or odd:
                out.problem = out.problem or "malformed"
            elif out.problem is None:
                out.replacements += struct.pack(">IB", mode, stage) + oid
            out.unnamed += 1
            return False
        out.named += 1
        if kind is not None or odd or length > MAX_PATH_BYTES:
            out.problem = out.problem or ("malformed" if kind is None and odd else "too_large")
            return False
        if out.problem is not None:
            return False
        if merge is not None:
            change = merge.entry(position)
            if change is _DELETED:
                return False
            if change is not None:
                mode, oid, stage = change
        answers.see(path, mode, oid, stage)
        return not whole and not out.unnamed and answers.done()

    stopped = _entries(stream, version, hash_size, count, visit, starts)
    if stopped:
        return out  # every wanted path has its own entry: tracked, split or not
    if stopped is None:
        out.diverged = True
        out.problem = out.problem or "malformed"
    end = stream.size - hash_size  # the trailing checksum (zeros with index.skipHash)
    seen = 0
    while stream.offset + _EXTENSION.size <= end:
        if seen == _MAX_EXTENSIONS:
            out.problem = out.problem or "malformed"  # more extensions than git writes
            break
        name_tag, size = _EXTENSION.unpack(stream.take(_EXTENSION.size))
        if size > end - stream.offset:
            out.problem = out.problem or "malformed"
            break
        if name_tag == b"link" and size >= hash_size:
            out.shared = stream.take(hash_size)
            if out.problem is None:
                out.link = stream.take(size - hash_size)
            else:
                stream.skip(size - hash_size)
        else:
            stream.skip(size)
        seen += 1
    if out.unnamed and out.shared is None:
        out.problem = out.problem or "malformed"  # an unnamed entry outside a split index
    return out


def _pread(descriptor: int, count: int, offset: int) -> bytes:
    """Up to ``count`` bytes at ``offset``. Windows has no os.pread: there the descriptor
    is moved and read, which is the same for the reader (every read seeks first)."""
    if hasattr(os, "pread"):
        data: bytes = os.pread(descriptor, count, offset)
        return data
    os.lseek(descriptor, offset, os.SEEK_SET)
    chunks: list[bytes] = []
    while count > 0:
        chunk = os.read(descriptor, count)
        if not chunk:
            break
        chunks.append(chunk)
        count -= len(chunk)
    return b"".join(chunks)


def _offset_table(descriptor: int, size: int, hash_size: int) -> list[tuple[int, int]] | None:
    """The blocks (offset, entries) of an index entry offset table, where git finds and
    validates one (read_eoie_extension, read_ieot_extension). With ``index.threads`` set,
    git reads the entries block by block from these offsets: a crafted table can have it
    read entries this scan, reading straight through, would not (review 4, S1)."""
    with_header = 8 + 4 + 20  # EOIE: the header, an offset and a SHA-1-sized hash
    at = size - with_header - hash_size
    if at < _HEADER.size:
        return None
    tail = _pread(descriptor, with_header + hash_size, at)
    if len(tail) < with_header + hash_size or tail[:4] != b"EOIE":
        return None
    extension_size, offset = struct.unpack_from(">II", tail, 4)
    if extension_size != 24 or not _HEADER.size <= offset < at:
        return None
    digest = hashlib.sha1() if hash_size == 20 else hashlib.sha256()
    stream = _Stream(descriptor, size, offset)
    table = None
    while stream.offset < at:
        header = stream.take(_EXTENSION.size)
        name_tag, extension_size = _EXTENSION.unpack(header)
        digest.update(header)
        if name_tag == b"IEOT" and table is None and extension_size <= size:
            table = stream.take(extension_size)
        else:
            stream.skip(extension_size)
    if stream.offset != at or digest.digest() != tail[12 : 12 + hash_size]:
        return None
    if table is None or len(table) < 4 or struct.unpack_from(">I", table)[0] != 1:
        return None
    blocks = [struct.unpack_from(">II", table, 4 + 8 * i) for i in range((len(table) - 4) // 8)]
    return blocks or None


def _scan_blocks(
    descriptor: int, size: int, hash_size: int, version: int, blocks: list[tuple[int, int]]
) -> None:
    """Each block of an offset table read as git's threads read it, for refused entries
    alone. A block git could not read is skipped (git gives up on the index); blocks
    that would have git read more than the whole file raise _Malformed("refused"): only a
    crafted table overlaps, and what git then reads cannot be bounded."""
    budget = size

    def nothing(*_: object) -> bool:
        return False

    for offset, count in blocks:
        stream = _Stream(descriptor, size, offset)
        try:
            _entries(stream, version, hash_size, min(count, MAX_ENTRIES), nothing)
        except _Malformed as error:
            if error.kind == "refused":
                raise
        budget -= stream.offset - offset
        if budget < 0:
            raise _Malformed("refused")


def _open_index(path: str) -> tuple[int, int] | None:
    """A descriptor and the size of a regular file, opened without blocking; None if it
    cannot be read that way."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
    except OSError:
        os.close(descriptor)
        return None
    if not stat.S_ISREG(info.st_mode):
        os.close(descriptor)
        return None
    return descriptor, info.st_size


def _scan_file(
    path: str,
    hash_size: int,
    answers: _Answers,
    *,
    whole: bool,
    merge: _Merge | None = None,
) -> _Scanned:
    """``_scan`` over the file at ``path``, and over the blocks of its offset table if it
    has one that git could read otherwise. Raises _Malformed("unreadable") when it cannot
    be opened as a regular file, and ("too_large") past the backstop (1 GiB), where it is
    not read at all."""
    opened = _open_index(path)
    if opened is None:
        raise _Malformed("unreadable")
    descriptor, size = opened
    try:
        if size > _BACKSTOP_BYTES:
            raise _Malformed("too_large")
        try:
            blocks = _offset_table(descriptor, size, hash_size)
        except _Malformed:
            blocks = None
        starts: dict[int, int] | None = None
        first = 0
        if blocks is not None:
            whole = True
            starts = {}
            for offset, count in blocks:
                if count:
                    starts[first] = offset
                first += count
        scanned = _scan(
            _Stream(descriptor, size), hash_size, answers, whole=whole, merge=merge, starts=starts
        )
        if blocks is not None and (scanned.diverged or first != scanned.count):
            scanned.problem = scanned.problem or "malformed"
            _scan_blocks(descriptor, size, hash_size, scanned.version, blocks)
        scanned.trailer = _pread(descriptor, hash_size, max(size - hash_size, 0))
        return scanned
    except struct.error:
        raise _Malformed from None
    finally:
        os.close(descriptor)


@dataclass
class Report:
    """What the index says: each wanted path's state, the object id of each FILE path's
    entry (none when it is in conflict), and why the index could not answer, if it could
    not: "refused" (an entry git itself would refuse, so a checkout could write outside
    the work tree), "split" (a split index git could not merge), "too_large",
    "malformed" or "unreadable". Only "refused" is a reason to deny where no host config
    is at stake; the others only make the answers unknown."""

    states: dict[str, State]
    ids: dict[str, bytes] = field(default_factory=dict)
    problem: str | None = None
    hash_size: int = 20


def _has_commits(gitdir: str) -> bool:
    """Whether HEAD names a commit: a detached object id, or a branch with a loose or
    packed ref (in the common directory for a linked worktree)."""
    head = _read(os.path.join(gitdir, "HEAD"), _MAX_POINTER_BYTES)
    if head is None:
        return False
    text = head.decode("utf-8", "replace").strip()
    if not text.startswith("ref:"):
        return bool(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", text))
    ref = text[len("ref:") :].strip()
    if ref == "refs/heads/.invalid":
        return True  # reftable (git 2.45+): refs are not files; assume commits (review 4, N4)
    common = gitdir
    pointer = _read(os.path.join(gitdir, "commondir"), _MAX_POINTER_BYTES)
    if pointer is not None:
        target = pointer.decode("utf-8", "replace").strip()
        common = os.path.normpath(target if os.path.isabs(target) else os.path.join(gitdir, target))
    for base in {gitdir, common}:
        if os.path.isdir(os.path.join(base, "reftable")):
            return True
        if os.path.isfile(os.path.join(base, *ref.split("/"))):
            return True
        packed = _read(os.path.join(base, "packed-refs"), MAX_INDEX_BYTES)
        if packed is not None and (" " + ref).encode() in packed:
            return True
    return False


def report(
    root: str,
    relatives: Iterable[str],
    *,
    whole: bool = True,
    gitdir: str | None = None,
    index: str | None = None,
) -> Report:
    """For each of ``relatives`` (``/``-separated, from the work tree root), what the index
    of the repository at ``root`` says (FILE, COVERED, ABSENT, or None for unknown), from
    one read and one pass. A split index is merged with its shared index as git merges
    them (review 4, N3), and the shared index is read for refused entries in any case.
    Every path is unknown when the index cannot be read (``Report.problem``).
    ``whole=False`` may stop early once every path has its own entry (``git clean`` asks
    only that). ``gitdir`` and ``index`` stand for ``--git-dir`` and ``GIT_INDEX_FILE``. No
    index at all reads as an empty one."""
    wanted = list(relatives)

    def unknown(problem: str) -> Report:
        return Report(dict.fromkeys(wanted), problem=problem)

    try:
        answers = _Answers(wanted)
        gitdir = gitdir or git_dir(root)
        if gitdir is None:
            return unknown("unreadable")
        index = index or os.path.join(gitdir, "index")
        if not os.path.lexists(index):
            if _has_commits(gitdir):
                # Deleted or moved: git reads it as empty, and reset --hard would write
                # every file of HEAD back. Whether a path is tracked is unknown.
                return unknown("missing")
            return Report(answers.result(False))  # a repository where nothing was ever added
        hash_size = _hash_size(gitdir)
        if hash_size is None:
            return unknown("unreadable")
        try:
            scanned = _scan_file(index, hash_size, answers, whole=whole)
        except _Malformed as error:
            return unknown(error.kind)
        if scanned.problem is not None:
            return Report(dict.fromkeys(wanted), problem=scanned.problem, hash_size=hash_size)
        if scanned.shared is None or not any(scanned.shared):
            ids = {answers.names[n]: oid for n, oid in answers.ids.items()}
            return Report(answers.result(False), ids, hash_size=hash_size)  # not split
        # A split index: git reads sharedindex.<id> beside the index's repository, or else
        # beside the index file, merges it, and gives up if its id is not the one named.
        name = "sharedindex." + scanned.shared.hex()
        shared = os.path.join(gitdir, name)
        if not os.path.exists(shared):
            shared = os.path.join(os.path.dirname(index), name)
        try:
            merge: _Merge | None = _Merge(scanned.link, bytes(scanned.replacements), 5 + hash_size)
        except _Malformed:
            merge = None  # git would die merging; the shared index is still read
        from_shared = _Answers(wanted)
        try:
            base = _scan_file(shared, hash_size, from_shared, whole=True, merge=merge)
        except _Malformed as error:
            return unknown("refused" if error.kind == "refused" else "split")
        if (
            merge is None
            or not merge.complete()
            or base.problem is not None
            or base.shared is not None
            or base.trailer != scanned.shared
        ):
            return Report(dict.fromkeys(wanted), problem="split", hash_size=hash_size)
        answers.absorb(from_shared)
        ids = {answers.names[n]: oid for n, oid in answers.ids.items()}
        return Report(answers.result(False), ids, hash_size=hash_size)
    except Exception:  # MemoryError and RecursionError included: never a crash, never a guess
        return unknown("unreadable")


def states(
    root: str,
    relatives: Iterable[str],
    *,
    whole: bool = True,
    gitdir: str | None = None,
    index: str | None = None,
) -> dict[str, State]:
    """``report``'s answers alone."""
    return report(root, relatives, whole=whole, gitdir=gitdir, index=index).states


def refused(root: str, *, gitdir: str | None = None, index: str | None = None) -> bool:
    """Whether the index holds an entry git itself would refuse (it could write outside
    the work tree). An index that is merely unreadable, split or too large is not."""
    return report(root, [], gitdir=gitdir, index=index).problem == "refused"


def worktree_differs(root: str, relative: str, answer: Report) -> bool | None:
    """Whether the work-tree file at ``relative`` differs from its index entry (git's blob
    hash of the file against the entry's object id), so a discarding command (``reset
    --hard``, ``stash``, ``checkout -f``) would rewrite it. None when the index gave no
    entry to compare with (unknown, in conflict, or not FILE)."""
    oid = answer.ids.get(relative)
    if oid is None:
        return None
    full = os.path.join(root, relative)
    try:
        info = os.lstat(full)
    except FileNotFoundError:
        return True  # deleted: a discarding command would bring it back
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode):
        content: bytes | None = os.fsencode(os.readlink(full))
    elif stat.S_ISREG(info.st_mode):
        content = _read(full, MAX_INDEX_BYTES)
    else:
        content = None
    if content is None:
        return True
    digest = hashlib.sha256 if answer.hash_size == 32 else hashlib.sha1
    if digest(b"blob %d\0" % len(content) + content).digest() == oid:
        return False
    # core.autocrlf=true or eol=crlf: the work tree has CRLF where the blob has LF, and git
    # sees no change (review 4, S4a).
    if b"\r\n" in content:
        normal = content.replace(b"\r\n", b"\n")
        if digest(b"blob %d\0" % len(normal) + normal).digest() == oid:
            return False
    return True


def tracked_paths(root: str, relatives: Iterable[str]) -> dict[str, bool | None]:
    """Whether each path is in the index as ``git ls-files --error-unmatch`` sees it (its
    own entry, or entries below it): True, False, or None when the index cannot say."""
    answer = states(root, relatives)
    return {
        relative: None if state is None else state != ABSENT for relative, state in answer.items()
    }


def tracked(root: str, relative: str) -> bool | None:
    """Whether ``relative`` is in the index of the repository at ``root``; None when the
    index cannot say for certain."""
    return tracked_paths(root, [relative])[relative]
