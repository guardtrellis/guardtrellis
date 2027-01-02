"""Where the audit log lives, and appending to, rotating and reading it safely.

On POSIX the log's directory is opened once without following a symlink, and every name in
it is opened relative to that descriptor, so nothing can be swapped in between a check and a
write. On Windows, names are checked with lstat before they are opened.

Appends: one ``os.write`` of one line (under MAX_LINE_BYTES) to a file opened with
O_APPEND, under a shared lock, so many hook processes can append at once. Rotation: under
the exclusive lock, by renaming, then the record is written to the fresh file. On POSIX a
process that cannot get the lock in time appends without rotating, so a record is never
dropped for a lock. Windows has no shared lock, and its C runtime's O_APPEND is a seek then
a write, so there every append takes the exclusive lock, and a record that cannot get it
in time is skipped rather than risk overwriting another.

A directory GuardTrellis creates, or its own default one, is made private; any other
directory is used as it is, or refused, but never re-permissioned.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
import threading
import time
from collections.abc import Callable, Generator, Iterator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path
from types import TracebackType

from ._record import MAX_LINE_BYTES

LOG_NAME = "audit.jsonl"
LOCK_SUFFIX = ".lock"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_BACKUPS = 5
MIN_MAX_BYTES = MAX_LINE_BYTES
MAX_MAX_BYTES = 1024**3
MAX_BACKUPS = 100
# The longest a record waits for the log's lock (a hook's whole p95 budget is 150 ms on
# POSIX, 300 ms on Windows, and a record may wait twice). Past it, a POSIX append goes ahead
# without the lock, as O_APPEND makes each write whole; Windows skips the record instead (see
# _APPEND_NEEDS_LOCK), so it waits longer. Readers hold the lock only to open their files.
LOCK_WAIT_S = 0.3 if sys.platform == "win32" else 0.1
# The most of one file a reader takes, from its end.
MAX_READ_BYTES = 64 * 1024 * 1024

_DIR_FD = (
    os.name == "posix"
    and os.open in os.supports_dir_fd
    and os.rename in os.supports_dir_fd
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
)
_POSIX_OWNER = hasattr(os, "geteuid") and hasattr(os, "fchmod")
_OPEN_FLAGS = (
    getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)  # a FIFO planted as the log never blocks the open
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOINHERIT", 0)
)
# What open(2) answers for a final symlink under O_NOFOLLOW (ELOOP; EMLINK on FreeBSD).
_LINK_ERRNOS = frozenset({errno.ELOOP, errno.EMLINK})
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

# The one write of a line; a name of its own so tests can fail it.
_os_write = os.write
# Windows has no shared lock, and its C runtime's O_APPEND is a seek then a write, so two
# unlocked appends can overwrite each other: there every append holds the lock, or is skipped.
_APPEND_NEEDS_LOCK = sys.platform == "win32"


class _Failure(OSError):
    """A log file or directory GuardTrellis will not use. ``reason`` is a fixed code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# --- Location -----------------------------------------------------------------------------


def default_path() -> Path:
    """The per-user log file for this platform (it may not exist yet).

    Linux and other POSIX: ``$XDG_STATE_HOME/guardtrellis/audit.jsonl``, by default
    ``~/.local/state/guardtrellis/audit.jsonl``. macOS:
    ``~/Library/Logs/GuardTrellis/audit.jsonl``. Windows:
    ``%LOCALAPPDATA%\\GuardTrellis\\logs\\audit.jsonl``.
    """
    return _default_path(sys.platform, os.environ, Path.home)


def _default_path(platform: str, environ: Mapping[str, str], home: Callable[[], Path]) -> Path:
    if platform == "win32":
        local = environ.get("LOCALAPPDATA")
        base = Path(local) if local else home() / "AppData" / "Local"
        return base / "GuardTrellis" / "logs" / LOG_NAME
    if platform == "darwin":
        return home() / "Library" / "Logs" / "GuardTrellis" / LOG_NAME
    state = environ.get("XDG_STATE_HOME", "")
    # The XDG spec says a relative value is invalid and must be ignored. Absolute by the
    # POSIX rule, whatever the host: Windows' own (3.13+) calls "/x/state" relative.
    base = Path(state) if state.startswith("/") else home() / ".local" / "state"
    return base / "guardtrellis" / LOG_NAME


def clamp_max_bytes(value: object) -> int:
    """A usable rotation size from any value: whole lines must fit."""
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_MAX_BYTES
    return min(max(value, MIN_MAX_BYTES), MAX_MAX_BYTES)


def clamp_backups(value: object) -> int:
    """A usable number of rotated files from any value: at least one, so a rotation never
    deletes the file other processes may still be appending to."""
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_BACKUPS
    return min(max(value, 1), MAX_BACKUPS)


# --- Opening safely -----------------------------------------------------------------------


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
    )


def _own(fd: int, info: os.stat_result, mode: int) -> None:
    """Refuse a file another user owns; take group and other access away from it."""
    if not _POSIX_OWNER:
        return
    if info.st_uid != os.geteuid():  # type: ignore[attr-defined,unused-ignore]
        raise _Failure("not_owner")
    if stat.S_IMODE(info.st_mode) & 0o077:
        os.fchmod(fd, mode)  # type: ignore[attr-defined,unused-ignore]


def _check_directory(fd: int, info: os.stat_result, *, mine: bool, write: bool) -> None:
    """The log lives only in a directory the user owns that no one else can write to. One
    GuardTrellis made, or its own default one (``mine``), is made private (0700) by a
    writer. Any other is never re-permissioned, and is refused when group or others can
    write to it, sticky bit or not: in /tmp another user could create our names first."""
    if not _POSIX_OWNER:
        return
    if info.st_uid != os.geteuid():  # type: ignore[attr-defined,unused-ignore]
        raise _Failure("not_owner")
    mode = stat.S_IMODE(info.st_mode)
    if mine:
        if write and mode != 0o700:
            os.fchmod(fd, 0o700)  # type: ignore[attr-defined,unused-ignore]
    elif mode & 0o022:
        raise _Failure("loose_directory")


def _make_directory(path: Path) -> bool:
    """Create ``path`` (0700) and any missing parents; whether this call created it."""
    os.makedirs(path.parent, exist_ok=True)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        return False
    return True


class _Directory:
    """The log's directory, opened without following a symlink. With ``write`` it is created
    when missing; see _check_directory for what is required of it. ``dedicated`` marks
    GuardTrellis's own default directory, which is tightened like one it created."""

    def __init__(self, path: Path, *, write: bool, dedicated: bool = False):
        self.path = path
        self.write = write
        self.dedicated = dedicated
        self.fd: int | None = None
        if _DIR_FD:
            self.fd = self._open()
        else:
            self._check()

    def _open(self) -> int:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)  # type: ignore[attr-defined,unused-ignore]
        created = False
        try:
            try:
                fd = os.open(self.path, flags)
            except FileNotFoundError:
                if not self.write:
                    raise
                created = _make_directory(self.path)
                fd = os.open(self.path, flags)
        except OSError as error:
            if error.errno in _LINK_ERRNOS:
                raise _Failure("symlink") from None
            raise
        try:
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise _Failure("not_directory")
            _check_directory(fd, info, mine=created or self.dedicated, write=self.write)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _check(self) -> None:
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            if not self.write:
                raise
            _make_directory(self.path)
            info = os.lstat(self.path)
        if _is_link(info):
            raise _Failure("symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise _Failure("not_directory")

    def open(self, name: str, flags: int) -> int:
        try:
            if self.fd is not None:
                return os.open(name, flags | _OPEN_FLAGS, 0o600, dir_fd=self.fd)
            target = self.path / name
            with suppress(FileNotFoundError):
                if _is_link(os.lstat(target)):
                    raise _Failure("symlink")
            return os.open(target, flags | _OPEN_FLAGS, 0o600)
        except OSError as error:
            if error.errno in _LINK_ERRNOS:
                raise _Failure("symlink") from None
            raise

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self) -> _Directory:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


def _open_file(directory: _Directory, name: str, *, write: bool) -> int:
    """A regular file of ours in the directory: for appending (created 0600, one link), or
    for reading."""
    flags = (os.O_RDWR | os.O_APPEND | os.O_CREAT) if write else os.O_RDONLY
    try:
        fd = directory.open(name, flags)
    except FileNotFoundError:
        if not write or directory.fd is None:
            raise
        # A concurrent create or rotation can make openat(O_CREAT) report ENOENT on
        # macOS. Retry once in the same opened directory, before writing any bytes.
        fd = directory.open(name, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _Failure("not_regular")
        if write:
            if _POSIX_OWNER and info.st_nlink != 1:
                raise _Failure("linked")
            _own(fd, info, 0o600)
        elif _POSIX_OWNER and info.st_uid != os.geteuid():  # type: ignore[attr-defined,unused-ignore]
            raise _Failure("not_owner")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _rename(directory: _Directory, source: str, target: str) -> None:
    if directory.fd is not None:
        os.rename(source, target, src_dir_fd=directory.fd, dst_dir_fd=directory.fd)
    else:
        os.replace(directory.path / source, directory.path / target)


# --- Locking ------------------------------------------------------------------------------

if sys.platform == "win32":
    import msvcrt

    def _try_lock(fd: int, exclusive: bool) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as error:
            if error.errno in (errno.EACCES, errno.EDEADLK):
                return False
            raise
        return True

    def _unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(fd: int, exclusive: bool) -> bool:
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _acquire(fd: int, exclusive: bool, deadline: float | None = None) -> bool:
    deadline = time.monotonic() + LOCK_WAIT_S if deadline is None else deadline
    while True:
        try:
            if _try_lock(fd, exclusive):
                return True
        except OSError:
            return False
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.001)


@contextmanager
def _locked(
    directory: _Directory,
    name: str,
    *,
    exclusive: bool,
    create: bool = True,
    deadline: float | None = None,
) -> Iterator[bool]:
    """Hold the log's lock: shared to append or read, exclusive to rotate. Yields whether
    it is held; it is not when the lock file cannot be opened (or, for a reader, does not
    exist) or LOCK_WAIT_S (or ``deadline``, time.monotonic()) runs out."""
    try:
        fd: int | None = _open_file(directory, name + LOCK_SUFFIX, write=create)
    except OSError:
        fd = None
    held = fd is not None and _acquire(fd, exclusive or _APPEND_NEEDS_LOCK, deadline)
    try:
        yield held
    finally:
        if fd is not None:
            if held:
                with suppress(OSError):
                    _unlock(fd)
            os.close(fd)


# --- Appending and rotating ---------------------------------------------------------------


def _write(fd: int, line: bytes) -> None:
    """One write of one line."""
    if len(line) > MAX_LINE_BYTES:
        raise ValueError("An audit line is too long")
    if sys.platform == "darwin":
        # Darwin checks RLIMIT_FSIZE against the descriptor offset before it applies
        # O_APPEND. A freshly opened descriptor starts at zero even for a full file.
        os.lseek(fd, 0, os.SEEK_END)
    if _os_write(fd, line) != len(line):
        raise _Failure("short_write")


def _ends_cleanly(fd: int, size: int) -> bool:
    """Whether the file is empty or ends with a newline. While others append, a size read
    mid-write can point inside their line, so only a holder of the exclusive lock may take
    False to mean a torn line (left by an earlier failed write)."""
    return size == 0 or not hasattr(os, "pread") or os.pread(fd, 1, size - 1) == b"\n"


def _size(directory: _Directory, name: str) -> int:
    fd = _open_file(directory, name, write=True)
    try:
        return os.fstat(fd).st_size
    finally:
        os.close(fd)


def _rotate(directory: _Directory, name: str, backups: int) -> None:
    for index in range(backups - 1, 0, -1):
        with suppress(FileNotFoundError):
            _rename(directory, f"{name}.{index}", f"{name}.{index + 1}")
    _rename(directory, name, f"{name}.1")


def append(
    path: Path,
    line: bytes,
    *,
    max_bytes: int,
    backups: int,
    dedicated: bool = False,
    lock_wait: float | None = None,
) -> None:
    """Append one line to the log at ``path``, rotating first when it would pass
    ``max_bytes``. ``dedicated``: the folder is GuardTrellis's own default one. Raises
    OSError (or ValueError) when the line was not written.

    ``lock_wait`` (seconds): the most this call waits for the log's locks in all, and the
    record needs them: past it, ``lock_timeout`` is raised and nothing is written. A hook
    writes its record before its answer with a short bound (cli/hook.py). Without it, each
    lock is waited for up to LOCK_WAIT_S and a POSIX append goes ahead without it."""
    if not path.is_absolute():
        raise _Failure("relative_path")
    name = path.name
    deadline = None if lock_wait is None else time.monotonic() + max(0.0, lock_wait)
    required = _APPEND_NEEDS_LOCK or lock_wait is not None
    with _Directory(path.parent, write=True, dedicated=dedicated) as directory:
        with _locked(directory, name, exclusive=False, deadline=deadline) as held:
            if not held and required:
                raise _Failure("lock_timeout")
            fd = _open_file(directory, name, write=True)
            try:
                size = os.fstat(fd).st_size
                fits = size == 0 or size + len(line) <= max_bytes
                if fits and _ends_cleanly(fd, size):
                    _write(fd, line)
                    return
            finally:
                os.close(fd)
        # The file needs rotating, or its end needs a look while no one else appends.
        with _locked(directory, name, exclusive=True, deadline=deadline) as held:
            if not held and required:
                raise _Failure("lock_timeout")
            # Only the holder of the exclusive lock rotates; without it, append and let a
            # later record rotate. Either way this record is written.
            if held and (size := _size(directory, name)) and size + len(line) > max_bytes:
                with suppress(OSError):
                    _rotate(directory, name, backups)
            fd = _open_file(directory, name, write=True)
            try:
                if held and not _ends_cleanly(fd, os.fstat(fd).st_size):
                    line = b"\n" + line  # close off a torn line so it cannot swallow this one
                _write(fd, line)
            finally:
                os.close(fd)


# --- Reading ------------------------------------------------------------------------------


def _read_tail(fd: int) -> bytes:
    size = os.fstat(fd).st_size
    start = max(0, size - MAX_READ_BYTES)
    os.lseek(fd, start, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = size - start
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    return data[data.find(b"\n") + 1 :] if start else data


def _names(name: str) -> list[str]:
    return [name, *(f"{name}.{index}" for index in range(1, MAX_BACKUPS + 1))]


def read_files(path: Path, *, dedicated: bool = False) -> Generator[bytes, None, None]:
    """The contents of the log's files, newest first: the current file, then .1, .2 and
    so on. Nothing when the log does not exist. Raises OSError for a folder or file that a
    writer would refuse, or one that cannot be read.

    Every file is opened under the shared lock, and read and handed out after it is
    released: a rotation cannot make a file appear twice, and no writer waits while the
    caller parses. (On Windows an open file cannot be renamed, so a rotation then waits for
    the reader; appends do not.)"""
    if not path.is_absolute():
        raise _Failure("relative_path")
    try:
        directory = _Directory(path.parent, write=False, dedicated=dedicated)
    except FileNotFoundError:
        return
    fds: list[int] = []
    try:
        with directory, _locked(directory, path.name, exclusive=False, create=False):
            for name in _names(path.name):
                try:
                    fds.append(_open_file(directory, name, write=False))
                except FileNotFoundError:
                    continue
        while fds:
            fd = fds.pop(0)
            try:
                data = _read_tail(fd)
            finally:
                os.close(fd)
            yield data
    finally:
        for fd in fds:
            os.close(fd)


def problem(path: Path, *, dedicated: bool = False) -> str | None:
    """Why a record could not be written at ``path``, as a fixed reason, or None. Looks
    without creating or changing anything; a missing folder is no problem (it is created)."""
    if not path.is_absolute():
        return "relative_path"
    try:
        directory = _Directory(path.parent, write=False, dedicated=dedicated)
    except FileNotFoundError:
        return None
    except OSError as error:
        return failure_reason(error)
    with directory:
        for name in [path.name + LOCK_SUFFIX, *_names(path.name)]:
            try:
                fd = _open_file(directory, name, write=False)
            except FileNotFoundError:
                continue
            except OSError as error:
                return failure_reason(error)
            try:
                if _POSIX_OWNER and name in (path.name, path.name + LOCK_SUFFIX):
                    if os.fstat(fd).st_nlink != 1:
                        return "linked"
            finally:
                os.close(fd)
    return None


# --- Reporting a failure ------------------------------------------------------------------

_warned = False
_warned_lock = threading.Lock()


def failure_reason(error: BaseException) -> str:
    if isinstance(error, _Failure):
        return error.reason
    if isinstance(error, OSError) and isinstance(error.errno, int):
        if error.errno in _LINK_ERRNOS:
            return "symlink"
        return errno.errorcode.get(error.errno, "OSError")
    kind = type(error)
    return kind.__name__ if kind.__module__ == "builtins" else "error"


def warn_once(error: BaseException) -> None:
    """One stderr line per process for the first failure, naming only its kind."""
    global _warned
    with _warned_lock:
        if _warned:
            return
        _warned = True
    with suppress(Exception):
        sys.stderr.write(
            f"guardtrellis: audit record not written ({failure_reason(error)}); "
            "later audit failures in this process are not reported\n"
        )
        sys.stderr.flush()
