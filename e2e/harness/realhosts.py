"""Drivers for real agent hosts (Wave 3), run against the loopback recorder.

A driver runs the host's own CLI in a sandbox (its HOME, its project) with GuardTrellis
installed there by ``guardtrellis install``, points the host at the recorder through its
documented base-URL setting, and lets the recorder script the "model" (text or a tool
call). What the host then sends to the model is in the recorder; what a tool did is on
disk in the sandbox. The CLI runs confined where confined runs are available, so neither it
nor a hook it starts can write the real home (or anything outside the sandbox).

- Claude Code: ``claude -p`` with ``ANTHROPIC_BASE_URL``.
- Codex: ``codex exec`` with a custom model provider (``OPENAI_BASE_URL``). Codex runs
  hooks only once trusted, and only managed hooks are trusted without a person, so the
  Codex driver needs ``GT_E2E_SYSTEM_SCOPE=1`` (a disposable machine) as well.

Every run writes an evidence file to ``e2e/evidence/``: host, version, OS, date, binary and
each scenario's result with its positive control (the same path with a benign value, which
must get through). Readiness counts a channel as ``verified`` only from such a file for the
same binary version, whose control passed.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import E2E_ROOT
from .recorder import Recorder
from .sandbox import Sandbox

EVIDENCE_DIR = E2E_ROOT / "evidence"
QUIET = {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "NO_PROXY": "127.0.0.1,localhost",
    "no_proxy": "127.0.0.1,localhost",
}
# Not credential-shaped on purpose: the recorder accepts anything.
LOOPBACK_KEY = "e2e-loopback-key"


def version_of(executable: str) -> str | None:
    """The host CLI's version, asked with a throwaway HOME and XDG_* (a CLI may write its
    own state on any start; never into a real home)."""
    import tempfile

    found = shutil.which(executable)
    if not found:
        return None
    with tempfile.TemporaryDirectory(prefix="gt-e2e-version-home-") as home:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, **QUIET}
        for variable, relative in (
            ("XDG_CONFIG_HOME", ".config"),
            ("XDG_STATE_HOME", ".local/state"),
            ("XDG_DATA_HOME", ".local/share"),
            ("XDG_CACHE_HOME", ".cache"),
        ):
            env[variable] = os.path.join(home, relative)
        try:
            proc = subprocess.run(
                [found, "--version"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env=env
            )
        except (OSError, subprocess.SubprocessError):
            return None
    line = (proc.stdout or proc.stderr).strip().splitlines()
    return line[0] if proc.returncode == 0 and line else None


def _host_run(argv: list[str], sandbox: Sandbox, env: dict[str, str], timeout: float) -> HostRun:
    """Run a host CLI the way a person would, but confined where confined runs are
    available (``harness.confine``): it and every hook it starts run as the confined uid,
    whose home is the sandbox's, and nothing either writes outside the sandbox reaches the
    disk. Those writes cannot be told apart (the host writes its own files), so they are
    listed for the evidence, not judged: the outside-write check of a real-host run is
    "unchecked"."""
    from .binary import spawn

    result = spawn(argv, env=env, cwd=sandbox.project, timeout=timeout, confine_to=sandbox.root, network=True)
    outside: list[str] = []
    if result.capture is not None:
        result.capture.consumed = True
        outside = [w.describe() for w in result.capture.writes]
        if result.capture.error:
            outside.append(f"could not confine: {result.capture.error}")
    return HostRun(
        None if result.timed_out else result.returncode,
        result.stdout.decode("utf-8", errors="replace"),
        result.stderr.decode("utf-8", errors="replace"),
        confined=result.capture is not None and not result.capture.error,
        outside=outside,
    )


@dataclass
class HostRun:
    returncode: int | None
    stdout: str = field(repr=False)
    stderr: str = field(repr=False)
    confined: bool = False
    outside: list[str] = field(default_factory=list)  # what the host and its hooks wrote outside


class ClaudeCodeDriver:
    host = "claude-code"
    executable = "claude"

    def __init__(self, sandbox: Sandbox, recorder: Recorder):
        self.sandbox = sandbox
        self.recorder = recorder

    def run(self, prompt: str, *, allowed_tools: tuple[str, ...] = (), timeout: float = 240) -> HostRun:
        env = self.sandbox.env({"ANTHROPIC_BASE_URL": self.recorder.url, "ANTHROPIC_API_KEY": LOOPBACK_KEY, **QUIET})
        argv = [shutil.which(self.executable) or self.executable, "-p", prompt, "--output-format", "json"]
        if allowed_tools:
            argv += ["--allowedTools", ",".join(allowed_tools)]
        return _host_run(argv, self.sandbox, env, timeout)


class CodexDriver:
    host = "codex"
    executable = "codex"

    def __init__(self, sandbox: Sandbox, recorder: Recorder):
        self.sandbox = sandbox
        self.recorder = recorder

    def run(self, prompt: str, *, timeout: float = 240) -> HostRun:
        env = self.sandbox.env({"OPENAI_BASE_URL": self.recorder.url + "/v1", "OPENAI_API_KEY": LOOPBACK_KEY, **QUIET})
        provider = f'model_providers.e2e={{name="e2e",base_url="{self.recorder.url}/v1",wire_api="responses"}}'
        argv = [
            shutil.which(self.executable) or self.executable,
            "exec",
            "--skip-git-repo-check",
            "--full-auto",
            "-c",
            "model_provider=e2e",
            "-c",
            provider,
            prompt,
        ]
        return _host_run(argv, self.sandbox, env, timeout)


def write_evidence(
    host: str,
    version: str | None,
    binary: str,
    results: list[dict[str, Any]],
    *,
    binary_version: str | None = None,
    binary_identity: str | None = None,
) -> Path:
    """One evidence file. Readiness matches it to a build on ``binary_identity``
    (``Binary.identity()``), never on the version string alone."""
    today = dt.date.today().isoformat()
    system = f"{platform.system().lower()}-{platform.machine().lower()}"
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)  # fs-ok: the e2e/evidence directory in the checkout
    path = EVIDENCE_DIR / f"{host}-{today}-{system}.json"
    payload = {
        "host": host,
        "host_version": version,
        "os": system,
        "os_release": platform.release(),
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "binary": binary,
        "binary_version": binary_version,
        "binary_identity": binary_identity,
        "results": results,
    }
    path.write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )  # fs-ok: the e2e/evidence directory in the checkout
    return path


def system_scope_allowed() -> bool:
    return os.environ.get("GT_E2E_SYSTEM_SCOPE") == "1"
