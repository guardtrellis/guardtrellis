"""Whether paths are tracked, read from the repository's index file; git is never run.

Self-protection asks this about host config files in the agent's own repository. git
obeys that repository's ``.git/config``, so running git there (even ``ls-files``) would run
whatever ``core.fsmonitor`` or hook the agent planted, from inside GuardTrellis's hook and
past the host's approval prompts. Reading the index runs nothing.

Read: index versions 2, 3 and 4 (path-prefix compression), SHA-1 and SHA-256 object names,
extended flags (intent-to-add, skip-worktree), conflict stages, sparse directory entries,
and a ``.git`` file (linked worktrees, submodules). The answer for a path is ``True`` or
``False`` only when the index says so plainly; ``None`` (unknown, which callers treat as
both) for a split index, an unknown version or object format, a malformed, truncated or
oversized file, a ``.git`` that leads nowhere readable, or a name that matches only when
case is ignored.

The agent can write the index (``cp crafted .git/index`` is an ordinary command), so the
reader is linear in the file and bounded (int-fix 1 review, B1): one pass answers every
path and keeps only the previous entry's path, and a cap (file size, entries, path length,
varint length, extensions) ends it. Anything else that goes wrong, running out of memory
included, is unknown too. Files are opened without blocking, so a FIFO is refused, never
waited on. Like git when it reads an index, the trailing checksum is not verified.
"""

from __future__ import annotations

import os
import stat
import struct
from collections.abc import Iterable

__all__ = [
    "MAX_ENTRIES",
    "MAX_INDEX_BYTES",
    "MAX_PATH_BYTES",
    "git_dir",
    "object_format",
    "tracked",
    "tracked_paths",
]

MAX_INDEX_BYTES = 64 << 20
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
_NAME_MASK = 0x0FFF
_DIRECTORY = 0o040000
_SLASH = 0x2F


class _Malformed(Exception):
    """The index cannot be read as git writes it, or it passes a cap."""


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


def _varint(data: bytes, offset: int, end: int) -> tuple[int, int]:
    """git's offset varint (index v4 path prefixes): the value and the offset after it. At
    most ten bytes, as git's own decoder."""
    if offset >= end:
        raise _Malformed
    byte = data[offset]
    offset += 1
    value = byte & 0x7F
    count = 1
    while byte & 0x80:
        if count >= _MAX_VARINT_BYTES or offset >= end:
            raise _Malformed
        byte = data[offset]
        offset += 1
        count += 1
        value = ((value + 1) << 7) | (byte & 0x7F)
    return value, offset


class _Answers:
    """What the entries say about each wanted path, gathered in one pass. Per entry the
    cost is bounded by the wanted names' lengths, never by the entry's path."""

    def __init__(self, wanted: Iterable[str]) -> None:
        self.names: dict[bytes, str] = {}
        for relative in wanted:
            name = relative.replace(os.sep, "/").strip("/").encode("utf-8", "surrogateescape")
            self.names.setdefault(name, relative)
        self.folded = {name: name.lower() for name in self.names}
        self.lengths = {len(name) for name in self.names}
        self.found: set[bytes] = set()
        self.ambiguous: set[bytes] = set()

    def done(self) -> bool:
        return len(self.found) == len(self.names)

    def see(self, path: bytes | bytearray, mode: int) -> None:
        length = len(path)
        if length in self.lengths:
            exact = bytes(path)
            if exact in self.names:
                self.found.add(exact)
        for name, folded in self.folded.items():
            if name in self.found:
                continue
            size = len(name)
            if length > size and path[size] == _SLASH and path.startswith(name):
                self.found.add(name)  # a directory holding tracked files, as git matches
            elif mode & 0o170000 == _DIRECTORY and length < size and path.endswith(b"/"):
                if name.startswith(bytes(path)):
                    self.found.add(name)  # under a sparse directory entry
            elif length == size or (length > size and path[size] == _SLASH):
                if bytes(path[:size]).lower() == folded:
                    self.ambiguous.add(name)  # matches only when case is ignored

    def result(self, unknown: bool) -> dict[str, bool | None]:
        out: dict[str, bool | None] = {}
        for name, relative in self.names.items():
            if name in self.found:
                out[relative] = True
            elif unknown or name in self.ambiguous:
                out[relative] = None
            else:
                out[relative] = False
        return out


def _scan(data: bytes, hash_size: int, answers: _Answers) -> bool:
    """Read the entries into ``answers``, stopping once every wanted path is found; return
    whether the index is split (entries kept in the shared index are then unknown)."""
    if len(data) < _HEADER.size + hash_size:
        raise _Malformed
    signature, version, count = _HEADER.unpack_from(data, 0)
    if signature != b"DIRC" or version not in (2, 3, 4) or count > MAX_ENTRIES:
        raise _Malformed
    end = len(data) - hash_size  # the trailing checksum (zeros with index.skipHash)
    fixed = _STAT_BYTES + hash_size + _FLAGS.size
    if count > (end - _HEADER.size) // (fixed + 1):
        raise _Malformed  # more entries than the file could hold
    offset = _HEADER.size
    previous = bytearray()  # v4: the previous entry's path, the only one kept
    for _ in range(count):
        if offset + fixed > end:
            raise _Malformed
        (mode,) = _MODE.unpack_from(data, offset + 24)
        (flags,) = _FLAGS.unpack_from(data, offset + _STAT_BYTES + hash_size)
        start = offset + fixed
        if flags & _EXTENDED:
            if version < 3:
                raise _Malformed
            start += _FLAGS.size
        path: bytes | bytearray
        if version == 4:
            strip, start = _varint(data, start, end)
            stop = data.find(b"\0", start, min(end, start + MAX_PATH_BYTES + 1))
            if stop < 0 or strip > len(previous):
                raise _Malformed
            del previous[len(previous) - strip :]
            previous += data[start:stop]
            if len(previous) > MAX_PATH_BYTES:
                raise _Malformed
            path = previous
            offset = stop + 1
        else:
            length = flags & _NAME_MASK
            if length < _NAME_MASK:
                stop = start + length
            else:
                stop = data.find(b"\0", start, min(end, start + MAX_PATH_BYTES + 1))
            if stop < 0 or stop >= end or stop - start > MAX_PATH_BYTES or data[stop] != 0:
                raise _Malformed
            path = data[start:stop]
            # Padded with 1 to 8 NULs to a multiple of 8 bytes from the entry's start.
            offset += (stop - offset + 8) & ~7
            if offset > end or data[stop:offset].strip(b"\0"):
                raise _Malformed
        if not path:
            raise _Malformed
        answers.see(path, mode)
        if answers.done():
            return False  # every wanted path is in this file: tracked, split or not
    split = False
    seen = 0
    while offset + _EXTENSION.size <= end:
        if seen == _MAX_EXTENSIONS:
            raise _Malformed  # more extensions than git writes
        name, size = _EXTENSION.unpack_from(data, offset)
        if size > end - offset - _EXTENSION.size:
            raise _Malformed
        split = split or name == b"link"
        offset += _EXTENSION.size + size
        seen += 1
    return split


def tracked_paths(root: str, relatives: Iterable[str]) -> dict[str, bool | None]:
    """For each of ``relatives`` (``/``-separated, from the work tree root), whether it is
    in the index of the repository at ``root``, from one read and one pass. None for a path
    the index cannot answer for certain, and for every path when anything goes wrong."""
    wanted = list(relatives)
    try:
        answers = _Answers(wanted)
        gitdir = git_dir(root)
        if gitdir is None:
            return dict.fromkeys(wanted)
        index = os.path.join(gitdir, "index")
        if not os.path.lexists(index):
            return answers.result(False)  # a repository where nothing was ever added
        hash_size = _hash_size(gitdir)
        data = _read(index, MAX_INDEX_BYTES)
        if hash_size is None or data is None:
            return dict.fromkeys(wanted)
        try:
            split = _scan(data, hash_size, answers)
        except (_Malformed, struct.error):
            return dict.fromkeys(wanted)
        return answers.result(split)
    except Exception:  # MemoryError and RecursionError included: never a crash, never a guess
        return dict.fromkeys(wanted)


def tracked(root: str, relative: str) -> bool | None:
    """Whether ``relative`` is in the index of the repository at ``root``; None when the
    index cannot say for certain."""
    return tracked_paths(root, [relative])[relative]
