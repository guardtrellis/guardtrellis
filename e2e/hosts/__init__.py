"""Host emulators: one per agent host, applying its documented hook semantics
(docs/spec/host-capabilities.md) to the hook config actually on disk."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from harness.sandbox import Sandbox

from . import claude_code, codex, copilot, cursor
from .base import Egress, Emulator, write_json
from .claude_code import ClaudeCode
from .codex import Codex
from .copilot import Copilot
from .cursor import Cursor

EMULATORS: dict[str, type[Emulator]] = {"claude-code": ClaudeCode, "codex": Codex, "copilot": Copilot, "cursor": Cursor}
MODULES = {"claude-code": claude_code, "codex": codex, "copilot": copilot, "cursor": cursor}


def emulator(host: str, sandbox: Sandbox, **options: Any) -> Emulator:
    return EMULATORS[host](sandbox, **options)


def events(host: str) -> tuple[str, ...]:
    return tuple(MODULES[host].EVENTS)


def reference_path(host: str, sandbox: Sandbox, scope: str = "project") -> Path:
    """Where the documented config for ``host`` lives in a sandbox."""
    base = sandbox.home if scope == "user" else sandbox.project
    return {
        "claude-code": base / ".claude" / "settings.json",
        "codex": base / ".codex" / "hooks.json",
        "copilot": (sandbox.home / ".copilot" / "hooks" if scope == "user" else sandbox.project / ".github" / "hooks")
        / "guardtrellis.json",
        "cursor": base / ".cursor" / "hooks.json",
    }[host]


def write_reference_config(
    host: str, sandbox: Sandbox, command_for: dict[str, str], scope: str = "project", **options: Any
) -> Path:
    """Write the documented config shape for ``host`` with one command per event."""
    return write_json(
        sandbox.root, reference_path(host, sandbox, scope), MODULES[host].reference_config(command_for, **options)
    )


__all__ = [
    "EMULATORS",
    "Egress",
    "Emulator",
    "emulator",
    "events",
    "reference_path",
    "write_reference_config",
]
