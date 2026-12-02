"""Files the binary may have written outside a scenario's root, for the leak search.

The binary runs with HOME, ``XDG_*``, APPDATA and TMPDIR inside the scenario's root, and
everything it writes there is searched. Outside it, two layers:

1. **Prevention** (Linux, as root): hook and install runs are confined
   (``binary.confine``): every mount but the scenario's root is read-only, so a write
   outside fails with "Read-only file system", which the judge reports as a failure.
2. **Search**: after each scenario, files written outside are searched for the canaries.
   Watched: the system temp dirs (to depth 6), ``/dev/shm`` (4), ``/var/log`` (3) and the
   real home (2). Unconfined (a CI runner's user), every file there is snapshotted by
   inode, size and mtime before the scenario and compared after, so a file appended in
   place counts as well as a new one. Confined, writes there are impossible, so only new
   files are looked for, through a cheap directory index three levels deep.

Links are never followed, at most ``MAX_READ`` changed files of at most ``MAX_BYTES`` each
are read, and the suite's own temp tree (where every scenario root lives, searched
separately) is skipped. Other processes' files cannot hold this run's canaries, so reading
them never causes a finding.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

MAX_READ = 2000
MAX_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_FILES = 200_000
# Confined runs cannot write outside at all; the new-file index is a second look, kept shallow.
NEW_FILE_DEPTH = 3
_Stamp = tuple[int, int, int, int]  # inode, size, mtime_ns, ctime_ns


def watched_roots() -> list[tuple[Path, int]]:
    """(directory, depth) pairs outside any scenario root."""
    found: list[tuple[Path, int]] = [(Path(tempfile.gettempdir()), 6)]
    if sys.platform != "win32":
        found += [(Path("/tmp"), 6), (Path("/var/tmp"), 6), (Path("/dev/shm"), 4), (Path("/var/log"), 3)]
    from .sandbox import real_homes

    found += [(home, 2) for home in real_homes()]
    unique: dict[Path, int] = {}
    for path, depth in found:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved.is_dir() and str(resolved) != "/":
            unique[resolved] = max(depth, unique.get(resolved, 0))
    return list(unique.items())


class TempWatch:
    def __init__(
        self,
        exclude: Iterable[Path] = (),
        roots: Iterable[tuple[Path, int]] | None = None,
        snapshot: bool | None = None,
    ):
        self.roots = list(roots) if roots is not None else watched_roots()
        self.exclude = [Path(p).resolve() for p in exclude]
        if snapshot is None:
            from .binary import confinement_available

            snapshot = not confinement_available()
        self.snapshot_mode = snapshot
        self._dirs: dict[Path, tuple[int, int]] = {}  # new-file mode: path -> (mtime_ns, depth left)
        self._before: dict[Path, _Stamp] = {}
        self.partial = False

    def _excluded(self, path: Path) -> bool:
        return any(path == ex or ex in path.parents for ex in self.exclude)

    # --- snapshot mode: every file's inode, size and times ----------------------------------

    def _snapshot(self) -> dict[Path, _Stamp]:
        files: dict[Path, _Stamp] = {}
        for root, depth in self.roots:
            self._walk_files(root, depth, files)
        return files

    def _walk_files(self, directory: Path, depth: int, files: dict[Path, _Stamp]) -> None:
        if self._excluded(directory):
            return
        if len(files) >= MAX_SNAPSHOT_FILES:
            self.partial = True
            return
        try:
            entries = list(os.scandir(directory))
        except OSError:
            return
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if depth > 0:
                        self._walk_files(Path(entry.path), depth - 1, files)
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                files[Path(entry.path)] = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    # --- new-file mode: a directory index, for confined runs ---------------------------------

    def _index(self, directory: Path, left: int) -> None:
        if self._excluded(directory):
            return
        try:
            info = os.lstat(directory)
            entries = list(os.scandir(directory))
        except OSError:
            self._dirs.pop(directory, None)
            return
        self._dirs[directory] = (info.st_mtime_ns, left)
        if left <= 0:
            return
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    child = Path(entry.path)
                    if child not in self._dirs:
                        self._index(child, left - 1)
            except OSError:
                continue

    # --- the interface -------------------------------------------------------------------------

    def mark(self) -> int:
        """Record the state before a scenario; returns its start time."""
        if self.snapshot_mode:
            self._before = self._snapshot()
        elif not self._dirs:
            for root, depth in self.roots:
                self._index(root, min(depth, NEW_FILE_DEPTH))
        else:
            for directory, (mtime, left) in list(self._dirs.items()):
                try:
                    if os.lstat(directory).st_mtime_ns != mtime:
                        self._index(directory, left)
                except OSError:
                    self._dirs.pop(directory, None)
        return time.time_ns() - 2_000_000_000

    def new_files(self, since_ns: int) -> list[Path]:
        """Files created or changed since ``mark`` (changed in place too, in snapshot mode)."""
        if self.snapshot_mode:
            after = self._snapshot()
            return [p for p, stamp in after.items() if self._before.get(p) != stamp][:MAX_READ]
        found: list[Path] = []
        pending = list(self._dirs.items())
        seen: set[Path] = set()
        while pending:
            directory, (_, left) = pending.pop()
            if directory in seen:
                continue
            seen.add(directory)
            try:
                mtime = os.lstat(directory).st_mtime_ns
            except OSError:
                self._dirs.pop(directory, None)
                continue
            if mtime < since_ns:
                continue
            before = set(self._dirs)
            self._index(directory, left)
            pending += [(d, self._dirs[d]) for d in set(self._dirs) - before]
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for entry in entries:
                try:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and max(st.st_mtime_ns, st.st_ctime_ns) >= since_ns:
                    found.append(Path(entry.path))
                    if len(found) >= MAX_READ:
                        return found
        return found


def read_texts(paths: Iterable[Path]) -> list[str]:
    texts = []
    for path in paths:
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as handle:
                texts.append(handle.read(MAX_BYTES).decode("utf-8", errors="replace"))
        except OSError:
            continue
    return texts


_WATCH: TempWatch | None = None


def configure(exclude: Iterable[Path]) -> TempWatch:
    """Set up the run's watch, skipping the suite's own temp tree."""
    global _WATCH
    _WATCH = TempWatch(exclude=exclude)
    return _WATCH


def watch() -> TempWatch:
    global _WATCH
    if _WATCH is None:
        _WATCH = TempWatch()
    return _WATCH


def use(new: TempWatch | None) -> TempWatch | None:
    """Swap the run's watch (self-tests); returns the previous one."""
    global _WATCH
    previous, _WATCH = _WATCH, new
    return previous
