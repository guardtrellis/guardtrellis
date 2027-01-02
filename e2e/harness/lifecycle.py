"""Helpers for lifecycle scenarios: running install-family commands safely and comparing
whole sandbox trees byte for byte.

Before an install-family command first writes in a run, ``safe_install`` runs it with
``--dry-run`` and refuses to go on if its output names a real home directory, so a binary
that ignored the sandbox's HOME would be caught before it wrote there. (The isolation
guard catches it afterwards as well.)
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
from pathlib import Path

import pytest

from . import safefs
from .binary import Binary, Result
from .sandbox import Sandbox, real_homes

SKIP_DIRS = {".git"}


def moved_binary(binary: Binary, sandbox: Sandbox, name: str) -> Binary:
    """Put a second copy under a sandbox-owned path without changing the original build."""
    source = Path(binary.argv[0])
    prefix = sandbox.root / name
    if (binary.version_info or {}).get("build", {}).get("frozen"):
        # A one-folder build must move with its interpreter and libraries. Use its
        # installer to verify and copy the complete bundle into this test's prefix.
        manifest = source.resolve().with_name("guardtrellis-manifest.json")
        contents = manifest.read_bytes()  # fs-ok: manifest beside the supplied test binary
        result = binary.run(
            ["self-install", "--manifest-sha256", hashlib.sha256(contents).hexdigest(), "--prefix", str(prefix)],
            sandbox,
        )
        if result.capture is not None:
            result.capture.consumed = True
        assert result.returncode == 0, result.err[-400:]
        copy = prefix / ("current/guardtrellis.exe" if os.name == "nt" else "bin/guardtrellis")
        assert result.text.strip() == str(copy)
    else:
        script = source.read_bytes()  # fs-ok: the user-supplied test executable, read only
        if len(binary.argv) != 1 or not script.startswith(b"#!"):
            pytest.skip("moving a binary requires a console script or a packaged build")
        copy = sandbox.safe_mkdir(prefix) / "guardtrellis"
        sandbox.write(copy, script, mode=0o755)
    return dataclasses.replace(binary, argv=[str(copy)], label=f"{binary.label} (copied to {name})")


def tree(sandbox: Sandbox) -> dict[str, bytes | str]:
    """Every file and directory under the sandbox's home and project: files as bytes,
    directories as "<dir>", symlinks as "<link:target>"."""
    found: dict[str, bytes | str] = {}
    for base in (sandbox.home, sandbox.project):
        for directory, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            here = Path(directory)
            for name in dirnames:
                path = here / name
                found[path.relative_to(sandbox.root).as_posix()] = (
                    f"<link:{os.readlink(path)}>" if path.is_symlink() else "<dir>"
                )
            for name in filenames:
                path = here / name
                rel = path.relative_to(sandbox.root).as_posix()
                found[rel] = f"<link:{os.readlink(path)}>" if path.is_symlink() else _contents(sandbox, path)
    return found


def diff(before: dict[str, bytes | str], after: dict[str, bytes | str]) -> list[str]:
    """Paths that differ, by name only (contents may hold anything)."""
    changed = []
    for key in sorted(set(before) | set(after)):
        if key not in before:
            changed.append(f"created {key}")
        elif key not in after:
            changed.append(f"removed {key}")
        elif before[key] != after[key]:
            changed.append(f"changed {key}")
    return changed


# (binary, command, host, options) whose dry run already showed only sandbox paths. The
# same command takes the same code path in every sandbox, so one vetting per run is enough.
_VETTED: set[tuple[str, ...]] = set()


class UnsafeInstall(AssertionError):
    """The dry run named a real home directory; the command was not run."""


def safe_install(binary: Binary, sandbox: Sandbox, command: str, host: str | None, *args: str) -> Result:
    argv = [command, *([host] if host else []), *args]
    key = (*binary.argv, *argv)
    if "--dry-run" not in args and key not in _VETTED:
        dry = binary.run([*argv, "--dry-run"], sandbox)
        shown = dry.text + dry.err
        for part in binary.argv:  # the binary's own path may sit under a real home
            shown = shown.replace(part, "<binary>")
        for home in real_homes():
            if str(home) != "/" and f"{home}{os.sep}" in shown:
                raise UnsafeInstall(f"`{command} --dry-run` names the real home {home}; not running it")
        if dry.returncode == 0:
            _VETTED.add(key)
    return binary.run(argv, sandbox)


def _contents(sandbox: Sandbox, path: Path) -> bytes | str:
    """A file's bytes, read the safe way; a FIFO, device or unreadable file is named."""
    try:
        return sandbox.safe_read_bytes(path)
    except (OSError, safefs.UnsafePath) as error:
        return f"<unreadable: {error}>"
