"""Every file the harness reads or writes inside a sandbox goes through here (e2e review 4,
B1: the root harness must never follow anything the binary could have planted).

The binary under test may leave anything in its sandbox: a symlink to a system file, a
FIFO, a device node, a directory swapped for a link. So:

- **Reads** (as the suite's own user, root in CI): every parent from the sandbox root down
  must be a real directory (``lstat``, never a link), the file is opened with
  ``O_NOFOLLOW | O_NONBLOCK``, must be a regular file (``fstat``), and at most ``cap``
  bytes are read; more is an error, never a silent truncation.
- **Writes, removals and links** before any run of the binary in that sandbox (a fresh
  sandbox the suite is filling) are made as the suite's user with the same checks
  (``O_NOFOLLOW``, real parent directories). After a run (``confine.tainted``), and where
  confined runs are available, they are made **confined**, as the sandbox's own uid, in
  the same kind of namespace the binary ran in: whatever a planted link points at, the
  write lands in a capture layer or is refused, and the suite's user never follows it.
  A write that the confined helper reports outside the sandbox, or cannot make, raises.

``tests/test_structure.py`` fails on any other file access in the suite's code that is
not marked ``# fs-ok: <reason>`` (a path that is not a sandbox's).
"""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
from collections.abc import Mapping
from pathlib import Path

MAX_READ = 64 * 1024 * 1024
_FLAGS_READ = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
_FLAGS_WRITE = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_TRUNC
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class UnsafePath(ValueError):
    """A sandbox path the harness refuses to follow, or could not touch safely."""


def _inside(root: Path, path: Path) -> Path:
    root = Path(os.path.abspath(root))
    path = Path(os.path.abspath(path))
    if path != root and root not in path.parents:
        raise UnsafePath(f"{path} is not inside the sandbox {root}")
    return path


def check_parents(root: Path, path: Path) -> Path:
    """Each directory from ``root`` down to ``path``'s parent is a real directory."""
    path = _inside(root, path)
    current = Path(os.path.abspath(root))
    for part in path.relative_to(current).parts[:-1]:
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            raise UnsafePath(f"{current} does not exist") from None
        if not stat.S_ISDIR(info.st_mode):
            kind = "a link" if stat.S_ISLNK(info.st_mode) else "not a directory"
            raise UnsafePath(f"{current} is {kind} (refusing to go through it)")
    return path


def exists(root: Path, path: Path) -> bool:
    """Whether ``path`` exists (itself, not what a link points at), parents checked."""
    path = check_parents(root, path)
    return os.path.lexists(path)


def is_link(root: Path, path: Path) -> bool:
    path = check_parents(root, path)
    return os.path.islink(path)


def read_bytes(root: Path, path: Path, *, cap: int = MAX_READ, follow_inside: bool = False) -> bytes:
    """``path``'s bytes. ``follow_inside``: a link is followed only when it resolves to a
    regular file inside ``root`` through real directories (a host reading a linked config)."""
    path = check_parents(root, path)
    if follow_inside and os.path.islink(path):
        target = Path(os.path.realpath(path))
        path = check_parents(root, target)
    fd = os.open(path, _FLAGS_READ)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafePath(f"{path} is not a regular file")
        if info.st_size > cap:
            raise UnsafePath(f"{path} is {info.st_size} bytes, over the {cap}-byte read limit")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise UnsafePath(f"{path} grew past the {cap}-byte read limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_text(root: Path, path: Path, **options: object) -> str:
    return read_bytes(root, path, **options).decode("utf-8")  # type: ignore[arg-type]


def readlink(root: Path, path: Path) -> str:
    path = check_parents(root, path)
    return os.readlink(path)


# --- Writes --------------------------------------------------------------------------------

_WRITER = r"""
import base64, json, os, stat, sys
root = sys.argv[1]
flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
def parents(path, create):
    current = root
    for part in os.path.relpath(path, root).split(os.sep)[:-1]:
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            if not create:
                raise SystemExit(f"{current} does not exist")
            os.mkdir(current, 0o755)
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise SystemExit(f"{current} is a link or not a directory (refusing to go through it)")
for op in json.load(sys.stdin):
    path = op["path"]
    if op["op"] == "write":
        parents(path, True)
        fd = os.open(path, flags, op["mode"])
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SystemExit(f"{path} is not a regular file")
        data = base64.b64decode(op["data"])
        while data:
            data = data[os.write(fd, data):]
        os.fchmod(fd, op["mode"])
        os.close(fd)
    elif op["op"] == "remove":
        parents(path, False)
        info = os.lstat(path)
        os.rmdir(path) if stat.S_ISDIR(info.st_mode) else os.unlink(path)
    elif op["op"] == "symlink":
        parents(path, True)
        os.symlink(op["target"], path)
    elif op["op"] == "mkdir":
        parents(path, True)
        if not os.path.isdir(path) or os.path.islink(path):
            os.mkdir(path, 0o755)
"""


def _confined(root: Path, ops: list[dict[str, object]]) -> None:
    """Run ``ops`` as the sandbox's uid, confined like the binary was."""
    from . import binary

    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "LC_ALL": "C.UTF-8"}
    result = binary.spawn(
        [sys.executable, "-I", "-S", "-c", _WRITER, str(root)],
        env=env,
        cwd=Path(root),
        stdin=json.dumps(ops).encode(),
        timeout=60,
        confine_to=Path(root),
    )
    capture = result.capture
    if capture is not None:
        capture.consumed = True
        if capture.writes:
            raise UnsafePath(
                "editing the sandbox wrote outside it, through something planted there: "
                + "; ".join(w.describe() for w in capture.writes[:5])
            )
    if result.returncode != 0:
        reason = result.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise UnsafePath(
            f"could not edit the sandbox as its own uid ({[o['path'] for o in ops][:3]}): "
            + (reason[-1] if reason else f"exit {result.returncode}")
        )


def _direct(root: Path, ops: list[dict[str, object]]) -> None:
    """Before any run of the binary in ``root``: as the suite's user, links refused."""
    for op in ops:
        path = Path(str(op["path"]))
        if op["op"] in ("write", "symlink"):
            _mkdirs(root, path.parent)
        elif op["op"] == "mkdir":
            _mkdirs(root, path)
            continue
        check_parents(root, path)
        if op["op"] == "write":
            fd = os.open(path, _FLAGS_WRITE, int(op["mode"]))  # type: ignore[call-overload]
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise UnsafePath(f"{path} is not a regular file")
                data = base64.b64decode(str(op["data"]))
                while data:
                    data = data[os.write(fd, data) :]
                os.fchmod(fd, int(op["mode"]))  # type: ignore[call-overload]
            finally:
                os.close(fd)
        elif op["op"] == "remove":
            info = os.lstat(path)
            if stat.S_ISDIR(info.st_mode):
                os.rmdir(path)
            else:
                os.unlink(path)  # never follows a final link
        elif op["op"] == "symlink":
            os.symlink(str(op["target"]), path)


def _mkdirs(root: Path, directory: Path) -> None:
    directory = _inside(root, directory)
    current = Path(os.path.abspath(root))
    for part in directory.relative_to(current).parts:
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            os.mkdir(current, 0o755)
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise UnsafePath(f"{current} is a link or not a directory (refusing to go through it)")


def _apply(root: Path, ops: list[dict[str, object]]) -> None:
    from . import confine

    for op in ops:
        _inside(root, Path(str(op["path"])))
    if confine.tainted(root) and confine.available():
        _confined(root, ops)
    else:
        _direct(root, ops)


def write_many(root: Path, files: Mapping[Path, bytes | str], mode: int = 0o644) -> None:
    ops: list[dict[str, object]] = []
    for path, data in files.items():
        raw = data.encode("utf-8") if isinstance(data, str) else data
        ops.append({"op": "write", "path": str(path), "data": base64.b64encode(raw).decode(), "mode": mode})
    if ops:
        _apply(root, ops)


def write_bytes(root: Path, path: Path, data: bytes, mode: int = 0o644) -> None:
    write_many(root, {path: data}, mode)


def write_text(root: Path, path: Path, text: str, mode: int = 0o644) -> None:
    write_many(root, {path: text}, mode)


def remove(root: Path, path: Path) -> None:
    _apply(root, [{"op": "remove", "path": str(path)}])


def symlink(root: Path, path: Path, target: str | Path) -> None:
    _apply(root, [{"op": "symlink", "path": str(path), "target": str(target)}])


def mkdirs(root: Path, path: Path) -> None:
    _apply(root, [{"op": "mkdir", "path": str(path)}])
