"""New files in the system temp directory, for leak search outside a scenario's root.

The binary runs with HOME, ``XDG_*``, APPDATA and TMPDIR inside the scenario's root, and
everything it writes there is searched. A binary that ignores TMPDIR and writes to the
system temp dir directly is caught here: after each scenario, every regular file created
in the system temp dirs since the scenario started is searched for the canaries.

Cost is bounded so it can run per scenario on a shared machine: directories are walked to
``MAX_DEPTH`` levels (``/tmp/a/b/c/file`` is found), only directories modified during the
scenario are listed for files, at most ``MAX_FILES`` files of at most ``MAX_BYTES`` each
are read, links are never followed, and the suite's own temp tree (where every scenario
root lives, searched separately) is skipped. Other processes' new files are read too; they
cannot hold this run's canaries, so they never cause a finding.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

MAX_DEPTH = 3
MAX_FILES = 400
MAX_BYTES = 2 * 1024 * 1024


def system_temp_dirs() -> list[Path]:
    found = [Path(tempfile.gettempdir())]
    if sys.platform != "win32":
        found += [Path("/tmp"), Path("/var/tmp")]
    unique: list[Path] = []
    for path in found:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved not in unique:
            unique.append(resolved)
    return unique


class TempWatch:
    """Remembers the directory tree of the system temp dirs (to ``MAX_DEPTH``) so that each
    check only stats the known directories and lists the ones that changed."""

    def __init__(self, exclude: Iterable[Path] = (), roots: Iterable[Path] | None = None):
        self.roots = list(roots) if roots is not None else system_temp_dirs()
        self.exclude = [Path(p).resolve() for p in exclude]
        self._dirs: dict[Path, tuple[int, int]] = {}  # path -> (mtime_ns, depth)

    def mark(self) -> int:
        """A start time for ``new_files``, a little early so coarse clocks do not miss;
        first brings the index up to date with directories created since the last check."""
        if not self._dirs:
            for root in self.roots:
                self._index(root, 0)
        else:
            for directory, (mtime, depth) in list(self._dirs.items()):
                try:
                    if os.lstat(directory).st_mtime_ns != mtime:
                        self._index(directory, depth)
                except OSError:
                    self._dirs.pop(directory, None)
        return time.time_ns() - 2_000_000_000

    def _excluded(self, path: Path) -> bool:
        return any(path == ex or ex in path.parents for ex in self.exclude)

    def _index(self, directory: Path, depth: int) -> None:
        if self._excluded(directory):
            return
        try:
            info = os.lstat(directory)
            entries = list(os.scandir(directory))
        except OSError:
            self._dirs.pop(directory, None)
            return
        self._dirs[directory] = (info.st_mtime_ns, depth)
        if depth >= MAX_DEPTH:
            return
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    child = Path(entry.path)
                    if child not in self._dirs:
                        self._index(child, depth + 1)
            except OSError:
                continue

    def new_files(self, since_ns: int) -> list[Path]:
        found: list[Path] = []
        pending = list(self._dirs.items())
        seen: set[Path] = set()
        while pending:
            directory, (_, depth) = pending.pop()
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
            self._index(directory, depth)  # registers subdirectories created meanwhile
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
                    if len(found) >= MAX_FILES:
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
