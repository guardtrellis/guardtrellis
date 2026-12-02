"""Whether a path is tracked, read from the repository's index file; git is never run.

Self-protection asks this about a host config file in the agent's own repository. git
obeys that repository's ``.git/config``, so running git there (even ``ls-files``) would run
whatever ``core.fsmonitor`` or hook the agent planted, from inside GuardTrellis's hook and
past the host's approval prompts. Reading the index runs nothing.

Read: index versions 2, 3 and 4 (path-prefix compression), SHA-1 and SHA-256 object names,
extended flags (intent-to-add, skip-worktree), conflict stages, sparse directory entries,
and a ``.git`` file (linked worktrees, submodules). The answer is ``True`` or ``False``
only when the index says so plainly; ``None`` (unknown, which callers treat as both) for a
split index, an unknown version, a malformed, truncated or oversized file, a ``.git`` that
leads nowhere readable, or a name that matches only when case is ignored.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import struct

__all__ = ["MAX_INDEX_BYTES", "git_dir", "tracked"]

MAX_INDEX_BYTES = 64 << 20
_MAX_POINTER_BYTES = 4096
_HEADER = struct.Struct(">4sII")
_STAT_BYTES = 40  # ctime, mtime (seconds and nanoseconds), dev, ino, mode, uid, gid, size
_MODE = struct.Struct(">I")
_FLAGS = struct.Struct(">H")
_EXTENDED = 0x4000
_NAME_MASK = 0x0FFF
_SHA256 = re.compile(rb"^\s*objectformat\s*=\s*sha256\s*$", re.IGNORECASE | re.MULTILINE)


class _Malformed(Exception):
    """The index cannot be read as git writes it."""


def _read(path: str, limit: int) -> bytes | None:
    """At most ``limit`` bytes of a regular file, None if missing or not one, or too big."""
    try:
        with open(path, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None
            data = handle.read(limit + 1)
    except OSError:
        return None
    return data if len(data) <= limit else None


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


def _hash_size(gitdir: str) -> int:
    """20 (SHA-1) unless the repository's config sets extensions.objectFormat = sha256. A
    linked worktree keeps that config in the common directory (``commondir``)."""
    common = gitdir
    pointer = _read(os.path.join(gitdir, "commondir"), _MAX_POINTER_BYTES)
    if pointer is not None:
        target = pointer.decode("utf-8", "replace").strip()
        common = os.path.normpath(target if os.path.isabs(target) else os.path.join(gitdir, target))
    config = _read(os.path.join(common, "config"), 1 << 20) or b""
    return 32 if _SHA256.search(config) else 20


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    """git's offset varint (index v4 path prefixes): value and the offset after it."""
    try:
        byte = data[offset]
        offset += 1
        value = byte & 0x7F
        while byte & 0x80:
            byte = data[offset]
            offset += 1
            value = ((value + 1) << 7) | (byte & 0x7F)
    except IndexError:
        raise _Malformed from None
    return value, offset


def _entries(data: bytes, hash_size: int) -> tuple[list[tuple[bytes, int]], int]:
    """Every (path, mode) in the index, and the offset where its extensions start."""
    if len(data) < _HEADER.size + hash_size:
        raise _Malformed
    # The trailing checksum covers everything before it (zeros: index.skipHash).
    trailer = data[-hash_size:]
    digest = hashlib.sha256 if hash_size == 32 else hashlib.sha1
    if trailer.strip(b"\0") and digest(data[:-hash_size]).digest() != trailer:
        raise _Malformed
    signature, version, count = _HEADER.unpack_from(data, 0)
    if signature != b"DIRC" or version not in (2, 3, 4):
        raise _Malformed
    end = len(data) - hash_size  # the trailing checksum
    fixed = _STAT_BYTES + hash_size + _FLAGS.size
    if count > (end - _HEADER.size) // (fixed + 1):
        raise _Malformed  # more entries than the file could hold
    offset = _HEADER.size
    previous = b""
    found: list[tuple[bytes, int]] = []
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
        if version == 4:
            strip, start = _varint(data, start)
            stop = data.find(b"\0", start, end)
            if stop < 0 or strip > len(previous):
                raise _Malformed
            path = previous[: len(previous) - strip] + data[start:stop]
            offset = stop + 1
        else:
            length = flags & _NAME_MASK
            stop = start + length if length < _NAME_MASK else data.find(b"\0", start, end)
            if stop < 0 or stop >= end or data[stop] != 0:
                raise _Malformed
            path = data[start:stop]
            # Padded with 1 to 8 NULs to a multiple of 8 bytes from the entry's start.
            offset += (stop - offset + 8) & ~7
            if offset > end or data[stop:offset].strip(b"\0"):
                raise _Malformed
        if not path:
            raise _Malformed
        found.append((path, mode))
        previous = path
    return found, offset


def _split(data: bytes, offset: int, hash_size: int) -> bool:
    """Whether the extensions name a shared index ("link"): then this file lists only some
    entries."""
    end = len(data) - hash_size
    while offset + 8 <= end:
        signature, size = struct.unpack_from(">4sI", data, offset)
        if signature == b"link":
            return True
        offset += 8 + size
    return False


def tracked(root: str, relative: str) -> bool | None:
    """Whether ``relative`` (``/``-separated, from the work tree root) is in the index of
    the repository at ``root``; None when the index cannot say for certain."""
    gitdir = git_dir(root)
    if gitdir is None:
        return None
    index = os.path.join(gitdir, "index")
    if not os.path.lexists(index):
        return False  # a repository where nothing was ever added
    data = _read(index, MAX_INDEX_BYTES)
    if data is None:
        return None
    hash_size = _hash_size(gitdir)
    try:
        entries, extensions = _entries(data, hash_size)
    except (_Malformed, struct.error):
        return None
    target = relative.replace(os.sep, "/").strip("/").encode("utf-8", "surrogateescape")
    folded = target.lower()
    below = target + b"/"
    ambiguous = False
    for path, mode in entries:
        if path == target or path.startswith(below):
            return True  # the file, or a directory holding tracked files (as git matches)
        if stat.S_ISDIR(mode) and path.endswith(b"/") and target.startswith(path):
            return True  # under a sparse directory entry
        if path.lower() == folded or path.lower().startswith(folded + b"/"):
            ambiguous = True
    if ambiguous or _split(data, extensions, hash_size):
        return None
    return False
