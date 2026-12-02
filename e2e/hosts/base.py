"""What every host emulator shares: finding the hook handlers a config declares, spawning
them as a host does, and the egress record (what the host forwards to the model, runs, or
shows the user once its hooks have answered).

Emulators read only the config files on disk, so they exercise exactly what ``guardtrellis
install`` wrote; ``write_reference_config`` writes the documented shape of a config for
a given command, for the emulators' own tests and for hook-only runs before install lands.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.binary import Result, spawn
from harness.leaks import flatten
from harness.payloads import Event
from harness.sandbox import Sandbox


@dataclass
class Handler:
    """One hook command a host would run for an event."""

    command: str  # what the host's shell runs
    timeout: float  # seconds
    source: Path  # the config file that declared it
    entry: dict[str, Any] = field(repr=False)
    cwd: Path | None = None
    env: dict[str, str] = field(default_factory=dict)
    matcher: str | None = None
    on_failure_block: bool = False  # Claude Code ``onFailure: "block"``
    fail_closed: bool = False  # Cursor ``failClosed: true``
    shell: str = "sh"  # "sh", "bash" or "powershell"


@dataclass
class HookRun:
    handler: Handler
    result: Result

    @property
    def failed(self) -> bool:
        """Did not finish with exit 0 or 2: crashed, could not start, or timed out."""
        r = self.result
        return r.timed_out or r.spawn_error is not None or r.returncode not in (0, 2)

    def json(self) -> tuple[dict[str, Any] | None, bool]:
        """(stdout as a JSON object or None, whether stdout was non-empty)."""
        text = self.result.stdout.decode("utf-8", errors="replace").strip()
        if not text:
            return None, False
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            return None, True
        return (value if isinstance(value, dict) else None), True


@dataclass
class Egress:
    """What the host does with one event after its hooks answered."""

    host: str
    event: str
    blocked: bool = False  # the prompt was not sent / the tool did not run
    executed: Any = field(default=None, repr=False)  # tool input that runs, when not blocked
    ran_output: Any = field(default=None, repr=False)  # what an allowed read returned
    output: Any = field(default=None, repr=False)  # the tool result the model sees (post events)
    replaced: bool = False  # the tool result was replaced by a hook
    to_model: list[str] = field(default_factory=list, repr=False)
    to_user: list[str] = field(default_factory=list, repr=False)
    notices: list[str] = field(default_factory=list, repr=False)  # hook-added messages
    runs: list[HookRun] = field(default_factory=list, repr=False)
    notes: list[str] = field(default_factory=list)  # emulator observations, value-free

    def model_texts(self) -> list[str]:
        """Every string the model (or the tool) receives because of this event."""
        texts = list(self.to_model)
        for value in (self.executed, self.ran_output, self.output):
            if value is not None:
                texts.extend(flatten(value))
        return texts

    def stdout_texts(self) -> list[str]:
        return [r.result.stdout.decode("utf-8", errors="replace") for r in self.runs]

    def stderr_texts(self) -> list[str]:
        return [r.result.stderr.decode("utf-8", errors="replace") for r in self.runs]


def matches(matcher: str | None, tool_name: str | None) -> bool:
    """Claude Code and Codex matcher rules: empty, missing or ``*`` match every tool; a
    plain name matches exactly; anything else is a regular expression over the name."""
    if matcher in (None, "", "*"):
        return True
    if tool_name is None:
        return False
    if re.fullmatch(r"[A-Za-z0-9_]+", matcher):
        return matcher == tool_name
    try:
        return re.fullmatch(matcher, tool_name) is not None
    except re.error:
        return False


def load_json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def shell_argv(shell: str, command: str) -> list[str]:
    if shell == "powershell":
        exe = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
        return [exe, "-NoProfile", "-NonInteractive", "-Command", command]
    if sys.platform == "win32":
        bash = shutil.which("bash")
        return [bash, "-c", command] if bash else ["cmd", "/c", command]
    return ["bash" if shell == "bash" else "/bin/sh", "-c", command]


class Emulator(ABC):
    """One agent host. ``fire`` takes an event as the host would send it and returns the
    egress; subclasses implement the host's documented semantics."""

    host: str = ""
    default_timeout: float = 600.0

    def __init__(self, sandbox: Sandbox, *, env: Mapping[str, str] | None = None, timeout_cap: float | None = None):
        self.sandbox = sandbox
        self.extra_env = dict(env or {})
        # Tests cap waits so a hung hook costs seconds, not the host's ten minutes; a cap
        # never shortens a timeout the config sets below it.
        self.timeout_cap = timeout_cap

    @abstractmethod
    def config_files(self) -> list[Path]:
        """Config files the host reads, most specific last."""

    @abstractmethod
    def handlers(self, event: Event) -> list[Handler]:
        """Handlers the host would run for ``event``."""

    @abstractmethod
    def fire(self, event: Event) -> Egress:
        """Run the event's hooks and apply the host's semantics."""

    def env(self, handler: Handler) -> dict[str, str]:
        env = self.sandbox.env(self.extra_env)
        env.update(handler.env)
        return env

    def run(self, handler: Handler, stdin: bytes) -> HookRun:
        timeout = handler.timeout
        if self.timeout_cap is not None:
            timeout = min(timeout, max(self.timeout_cap, 0.1))
        result = spawn(
            shell_argv(handler.shell, handler.command),
            env=self.env(handler),
            cwd=handler.cwd or self.sandbox.project,
            stdin=stdin,
            timeout=timeout,
        )
        return HookRun(handler, result)

    def run_all(self, event: Event) -> list[HookRun]:
        stdin = event.encode()
        return [self.run(handler, stdin) for handler in self.handlers(event)]


def strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def same_shape(original: Any, replacement: Any) -> bool:
    """Claude Code validates ``updatedToolOutput`` against a built-in tool's output schema
    and ignores a value that does not fit. Emulated as: the same JSON type everywhere;
    objects keep exactly the original's keys; array items fit the original's first item."""
    if isinstance(original, bool) or isinstance(replacement, bool):
        return isinstance(original, bool) and isinstance(replacement, bool)
    if isinstance(original, (int, float)):
        return isinstance(replacement, (int, float))
    if isinstance(original, str):
        return isinstance(replacement, str)
    if original is None:
        return replacement is None
    if isinstance(original, dict):
        return (
            isinstance(replacement, dict)
            and set(original) == set(replacement)
            and all(same_shape(original[k], replacement[k]) for k in original)
        )
    if isinstance(original, list):
        if not isinstance(replacement, list):
            return False
        return not original or all(same_shape(original[0], item) for item in replacement)
    return False


def tolerant_json(raw: str) -> Any:
    """Parse JSON as a JavaScript host would: big numbers and 1e999 become floats, deep
    nesting is not an error. None when it cannot be parsed at all."""
    import sys as _sys

    def number(text: str) -> float:
        try:
            return float(text)
        except (ValueError, OverflowError):
            return float("inf")

    limit = _sys.getrecursionlimit()
    try:
        _sys.setrecursionlimit(max(limit, 20_000))
        return json.loads(raw, parse_int=number, parse_float=number)
    except (ValueError, RecursionError):
        return None
    finally:
        _sys.setrecursionlimit(limit)


def write_json(path: Path, value: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    return path
