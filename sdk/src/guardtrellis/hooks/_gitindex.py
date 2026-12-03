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

import hashlib
import os
import re
import stat
import struct
import unicodedata
from collections.abc import Iterable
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


def _component(name: str) -> str:
    """A path component as case-insensitive, normalising file systems see it: case folded,
    NFC, HFS+-ignorable code points dropped, an NTFS stream suffix (``:...``) and trailing
    dots and spaces removed."""
    folded = unicodedata.normalize("NFC", name.translate(_HFS_IGNORED).casefold())
    return folded.split(":", 1)[0].rstrip(" .") or folded


def _judge(path: bytes | bytearray, mode: int, start: int = 0) -> str | None:
    """None for an entry path git checks out as it reads; "refused" for one git's
    verify_path refuses: a leading ``/``, an empty, ``.`` or ``..`` component, a ``.git``
    component in any spelling NTFS or HFS+ treats as one, and on Windows a backslash;
    "too_large" for a component over 255 bytes (no file system takes it), which only makes
    the index unknown. Only a sparse directory entry ends with ``/``; "malformed" if not.

    Only the components from the one holding ``start`` on are read: an index v4 entry
    changes the previous path from there, and the components before were read with it. So
    the work per entry is bounded by what the entry itself adds, plus one component."""
    end = len(path)
    if mode & 0o170000 == _DIRECTORY:
        if not path.endswith(b"/"):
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
        self.heads = {_component(parts[0]) for parts in self.parts.values()}
        self.depth = max((len(parts) for parts in self.parts.values()), default=0)
        self.lengths = {len(name) for name in self.names}
        self.file: set[bytes] = set()
        self.covered: set[bytes] = set()
        self.ambiguous: set[bytes] = set()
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
        bytes (longer ones were refused), and only those whose first component could be
        the wanted one's."""
        parts_read: list[str] = []
        position = 0
        for _ in range(self.depth):
            slash = path.find(b"/", position, position + _MAX_COMPONENT + 1)
            stop = slash if slash >= 0 else min(len(path), position + _MAX_COMPONENT)
            part = bytes(path[position:stop]).decode("utf-8", "surrogateescape")
            if not parts_read and _component(part) not in self.heads:
                if not _SHORT_NAME.match(part):
                    return
            parts_read.append(part)
            if slash < 0:
                break
            position = slash + 1
        entry = [part for part in parts_read if part]
        for name, parts in self.parts.items():
            if len(entry) < len(parts):
                continue
            pairs = list(zip(entry, parts, strict=False))  # entry is the longer
            if any(e != w for e, w in pairs) and all(_same_name(e, w) for e, w in pairs):
                self.ambiguous.add(name)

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


def _scan(data: bytes, hash_size: int, answers: _Answers, *, whole: bool) -> bytes | None:
    """Read the entries into ``answers``. Return the shared index's object id when the
    index is split (the ``link`` extension), else None. Raises _Malformed with its kind.
    Unless ``whole``, stops once every wanted path has its own entry."""
    if len(data) < _HEADER.size + hash_size:
        raise _Malformed
    signature, version, count = _HEADER.unpack_from(data, 0)
    if signature != b"DIRC" or version not in (2, 3, 4):
        raise _Malformed
    if count > MAX_ENTRIES:
        raise _Malformed("too_large")
    end = len(data) - hash_size  # the trailing checksum (zeros with index.skipHash)
    fixed = _STAT_BYTES + hash_size + _FLAGS.size
    if count > (end - _HEADER.size) // (fixed + 1):
        raise _Malformed  # more entries than the file could hold
    offset = _HEADER.size
    previous = bytearray()  # v4: the previous entry's path, the only one kept
    unnamed = 0  # entries with no name: a split index's replacements, else malformed
    for _ in range(count):
        if offset + fixed > end:
            raise _Malformed
        (mode,) = _MODE.unpack_from(data, offset + 24)
        oid = data[offset + _STAT_BYTES : offset + _STAT_BYTES + hash_size]
        (flags,) = _FLAGS.unpack_from(data, offset + _STAT_BYTES + hash_size)
        start = offset + fixed
        if flags & _EXTENDED:
            if version < 3:
                raise _Malformed
            start += _FLAGS.size
        path: bytes | bytearray
        changed = 0  # where this entry's path starts to differ from the previous one's
        if version == 4:
            strip, start = _varint(data, start, end)
            stop = data.find(b"\0", start, min(end, start + MAX_PATH_BYTES + 1))
            if stop < 0:
                raise _Malformed("too_large" if end - start > MAX_PATH_BYTES else "malformed")
            if strip > len(previous):
                raise _Malformed
            changed = len(previous) - strip
            del previous[changed:]
            previous += data[start:stop]
            if len(previous) > MAX_PATH_BYTES:
                raise _Malformed("too_large")
            path = previous
            offset = stop + 1
        else:
            length = flags & _NAME_MASK
            if length < _NAME_MASK:
                stop = start + length
            else:
                stop = data.find(b"\0", start, min(end, start + MAX_PATH_BYTES + 1))
                if stop < 0 and end - start > MAX_PATH_BYTES:
                    raise _Malformed("too_large")
            if stop < 0 or stop >= end or data[stop] != 0:
                raise _Malformed
            path = data[start:stop]
            # Padded with 1 to 8 NULs to a multiple of 8 bytes from the entry's start.
            offset += (stop - offset + 8) & ~7
            if offset > end or data[stop:offset].strip(b"\0"):
                raise _Malformed
        if not path:
            unnamed += 1
            continue
        kind = _judge(path, mode, changed)
        if kind is not None:
            raise _Malformed(kind)
        answers.see(path, mode, oid, (flags >> 12) & 3)
        if not whole and not unnamed and answers.done():
            return None  # every wanted path has its own entry here: tracked, split or not
    shared = None
    seen = 0
    while offset + _EXTENSION.size <= end:
        if seen == _MAX_EXTENSIONS:
            raise _Malformed  # more extensions than git writes
        name, size = _EXTENSION.unpack_from(data, offset)
        if size > end - offset - _EXTENSION.size:
            raise _Malformed
        if name == b"link" and size >= hash_size:
            start = offset + _EXTENSION.size
            shared = data[start : start + hash_size]
        offset += _EXTENSION.size + size
        seen += 1
    if unnamed and shared is None:
        raise _Malformed  # an unnamed entry outside a split index
    return shared


@dataclass
class Report:
    """What the index says: each wanted path's state, the object id of each FILE path's
    entry (none when it is in conflict), and why the index could not answer, if it could
    not: "refused" (an entry git itself would refuse, so a checkout could write outside
    the work tree), "split" (entries kept in the shared index are not read), "too_large",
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
    common = gitdir
    pointer = _read(os.path.join(gitdir, "commondir"), _MAX_POINTER_BYTES)
    if pointer is not None:
        target = pointer.decode("utf-8", "replace").strip()
        common = os.path.normpath(target if os.path.isabs(target) else os.path.join(gitdir, target))
    for base in {gitdir, common}:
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
    one read and one pass; a split index's shared index is read too, for refused entries.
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
        data = _read(index, MAX_INDEX_BYTES)
        if data is None:
            too_big = os.path.isfile(index) and os.path.getsize(index) > MAX_INDEX_BYTES
            return unknown("too_large" if too_big else "unreadable")
        try:
            shared = _scan(data, hash_size, answers, whole=whole)
        except _Malformed as error:
            return unknown(error.kind)
        except struct.error:
            return unknown("malformed")
        ids = {answers.names[n]: oid for n, oid in answers.ids.items()}
        if shared is None:
            return Report(answers.result(False), ids, hash_size=hash_size)
        # A split index: its shared index holds the other entries; read it for refused
        # ones. Answers stay unknown for paths without their own entry in the split file.
        problem = "split"
        shared_data = _read(os.path.join(gitdir, "sharedindex." + shared.hex()), MAX_INDEX_BYTES)
        if shared_data is not None:
            try:
                _scan(shared_data, hash_size, _Answers([]), whole=True)
            except _Malformed as error:
                if error.kind == "refused":
                    return unknown("refused")
            except struct.error:
                pass
        return Report(answers.result(True), ids, problem=problem, hash_size=hash_size)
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
    return digest(b"blob %d\0" % len(content) + content).digest() != oid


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
