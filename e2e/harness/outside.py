"""What the binary wrote outside a scenario's root, for the judge.

**Confined** (Linux as root; CI's mode, required there): each run's own capture
(``harness.confine``) lists every file it created or changed anywhere outside the
sandbox. Every such write is a problem, canary or not, and its bytes are searched for the
canaries. A run that should have been confined and was not, or whose capture could not
be read in full, leaves the check unchecked.

**Unconfined** (non-root development machines, macOS; never CI): best effort, in the
places a user-level binary would write: the real home (top-level files and the
``.config``, ``.local/state``, ``.local/share``, ``.cache`` and macOS ``Library/Logs`` and
``Library/Application Support`` trees, two levels down), new files anywhere under the
temp dir, ``/dev/shm`` and ``/var/log``. Other processes write there too, so only files
holding a canary are problems. Each place has its own budget; a place over budget, or a
directory this user could write but cannot list, marks the scenario's check unchecked
with the reason, and the run summary counts them. Nothing is capped silently.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .leaks import expanded_texts

MAX_BYTES_READ = 64 * 1024 * 1024
BUDGET = 20_000  # entries per place per scan
HOME_TREES = (".config", ".local/state", ".local/share", ".cache", "Library/Logs", "Library/Application Support")
_Stamp = tuple[int, int, int, int]  # inode, size, mtime_ns, ctime_ns


@dataclass
class Found:
    """One write outside: where, what kind, and where its bytes can be read."""

    path: str
    kind: str
    read_from: Path | None
    names: list[str] = field(default_factory=list)  # its path, a link's target, xattrs

    def describe(self) -> str:
        return f"{self.kind} {self.path}"


@dataclass
class Observation:
    writes: list[Found] = field(default_factory=list)
    report_every_write: bool = False  # confined: any write at all is a problem
    unchecked: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # runs that could not be confined: failures

    def problems(self) -> list[str]:
        found = [f"could not confine {e}" if "filled up" not in e else e for e in self.errors]
        if self.report_every_write:
            found += [f"wrote outside the scenario's root: {w.describe()}" for w in self.writes]
        return found

    @property
    def mode(self) -> str:
        if self.unchecked:
            return "unchecked"
        return "confined" if self.report_every_write else "best effort"


@dataclass(frozen=True)
class Place:
    path: Path
    depth: int
    new_only: bool  # the temp dir: new files only (appends there are not looked for)


def places() -> list[Place]:
    from .sandbox import real_homes

    found: list[Place] = []
    for home in real_homes():
        found.append(Place(home, 0, False))
        found += [Place(home / tree, 2, False) for tree in HOME_TREES]
    found.append(Place(Path(tempfile.gettempdir()), 64, True))
    if sys.platform != "win32":
        found += [Place(Path("/dev/shm"), 8, False), Place(Path("/var/log"), 8, False)]
    unique: dict[Path, Place] = {}
    for place in found:
        try:
            resolved = place.path.resolve()
        except OSError:
            continue
        if resolved.is_dir() and str(resolved) != "/":
            unique.setdefault(resolved, Place(resolved, place.depth, place.new_only))
    return list(unique.values())


class Watch:
    """The unconfined, best-effort watch for one scenario: ``start()``, then ``finish()``."""

    def __init__(self, exclude: Iterable[Path] = (), roots: Iterable[Place] | None = None):
        self.places = list(roots) if roots is not None else places()
        self.exclude = [Path(p).resolve() for p in exclude]
        self._before: dict[Path, _Stamp] = {}
        self._since = 0

    def _excluded(self, path: Path) -> bool:
        if path.name.startswith("pytest-of-"):
            return True  # every user's pytest trees; this session's is searched separately
        return any(path == ex or ex in path.parents for ex in self.exclude)

    def _walk(self, place: Place, files: dict[Path, _Stamp], gaps: list[str], new_only: bool) -> None:
        count = 0
        pending = [(place.path, place.depth)]
        while pending:
            directory, depth = pending.pop()
            if self._excluded(directory):
                continue
            try:
                entries = list(os.scandir(directory))
            except PermissionError:
                if os.access(directory, os.W_OK | os.X_OK):
                    gaps.append(f"{directory}: writable but not readable")
                continue
            except OSError:
                continue
            for entry in entries:
                count += 1
                if count > BUDGET:
                    gaps.append(f"{place.path}: over {BUDGET} entries")
                    return
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if depth > 0:
                            pending.append((Path(entry.path), depth - 1))
                        continue
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if new_only and max(info.st_mtime_ns, info.st_ctime_ns) < self._since:
                    continue
                files[Path(entry.path)] = (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def start(self) -> None:
        self._since = time.time_ns() - 2_000_000_000
        self._before = {}
        for place in self.places:
            if not place.new_only:
                self._walk(place, self._before, [], False)

    def finish(self) -> Observation:
        seen = Observation()
        for place in self.places:
            files: dict[Path, _Stamp] = {}
            self._walk(place, files, seen.unchecked, place.new_only)
            for path, stamp in files.items():
                if place.new_only:
                    seen.writes.append(Found(str(path), "new or changed file", path, [str(path)]))
                elif path not in self._before:
                    seen.writes.append(Found(str(path), "new file", path, [str(path)]))
                elif self._before[path] != stamp:
                    seen.writes.append(Found(str(path), "changed file", path, [str(path)]))
        seen.unchecked = sorted(set(seen.unchecked))
        return seen


def read_texts(found: Iterable[Found]) -> list[str]:
    texts = []
    for item in found:
        if item.read_from is None:
            continue
        try:
            # Captured copies (made by the wrapper) or files in the watched places: never
            # through a link, never blocking on a FIFO, regular files only.
            fd = os.open(
                item.read_from, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            )  # fs-ok: a capture copy or a watched file, never a sandbox; no-follow, non-blocking
            with os.fdopen(fd, "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    continue
                texts += expanded_texts(handle.read(MAX_BYTES_READ))  # compressed layers too
        except OSError:
            continue
    return texts


_EXCLUDE: list[Path] = []
_ROOTS: list[Place] | None = None


def configure(exclude: Iterable[Path]) -> None:
    """Skip the suite's own temp tree (searched separately)."""
    _EXCLUDE[:] = [Path(p) for p in exclude]


def use_places(roots: list[Place] | None) -> list[Place] | None:
    """Swap the unconfined watch's places (self-tests); returns the previous ones."""
    global _ROOTS
    previous, _ROOTS = _ROOTS, roots
    return previous


class Session:
    """``begin()`` before a scenario's runs, ``end(results)`` after: one Observation."""

    def __init__(self) -> None:
        from . import confine

        self.confined = confine.available()
        self.watch = None if self.confined else Watch(_EXCLUDE, _ROOTS)
        if self.watch is not None:
            self.watch.start()

    def end(self, results: Iterable[object]) -> Observation:
        if self.watch is not None:
            return self.watch.finish()
        seen = Observation(report_every_write=True)
        for index, result in enumerate(results):
            capture = getattr(result, "capture", None)
            if capture is None:
                seen.unchecked.append(f"run {index} was not confined")
                continue
            capture.consumed = True
            if capture.error:
                seen.errors.append(f"run {index}: {capture.error}")
            if not capture.complete:
                seen.unchecked.append(f"run {index}: " + "; ".join(capture.notes[-3:]))
            seen.writes += [Found(w.path, w.kind, w.copy, w.names()) for w in capture.writes]
            if capture.full:
                seen.errors += [f"run {index}: the capture filled up ({name})" for name in capture.full]
        return seen


def begin() -> Session:
    return Session()
