"""Drivers for real agent hosts (Wave 3), run against the loopback recorder.

A driver runs the host's own CLI in a sandbox (its HOME, its project) with GuardTrellis
installed there by ``guardtrellis install``, points the host at the recorder through its
documented base-URL setting, and lets the recorder script the "model" (text or a tool
call). What the host then sends to the model is in the recorder; what a tool did is on
disk in the sandbox. The CLI runs confined where confined runs are available, so neither it
nor a hook it starts can write the real home (or anything outside the sandbox).

- Claude Code: ``claude -p`` with ``ANTHROPIC_BASE_URL``; through ``guardtrellis install``
  (test_real_hosts.py) and through the arm's plugin (test_real_hosts_claude_code_plugin.py).
- Codex (0.173+, which has no ``--full-auto``): ``codex exec`` with a custom model provider,
  its own sandbox and approvals off (the run is confined already). Codex runs a user hook
  only once someone trusted it; ``trust_hooks`` passes ``--dangerously-bypass-hook-trust``,
  Codex's flag for automation that vets hooks elsewhere (test_real_hosts_codex_user_scope.py).
  Managed hooks are trusted by policy but need system paths (``GT_E2E_SYSTEM_SCOPE=1``).
- Copilot CLI: ``copilot -p`` with its bring-your-own-model settings. On first start it
  unpacks its runtime (over 300 MiB) into its cache, which does not fit a sandbox (256 MiB)
  or a capture. ``copilot_cache()`` fills one cache per session, confined, in a directory of
  its own under the temp dir (no size limit is raised); every run then reads it through
  ``COPILOT_CACHE_HOME`` (confined, it is read only: a write there lands in the capture).
  ``GT_E2E_COPILOT_CACHE`` names a cache filled beforehand instead.

Every run writes an evidence file to ``e2e/evidence/``, one per host and route: host,
version, OS, date, binary and each scenario's result with its positive control (the same
path with a benign value, which must get through). Readiness counts a channel as
``verified`` only from such a file for the same build, whose control passed.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import platform
import shlex
import shutil
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import E2E_ROOT, jsonschema_lite, spec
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


@contextmanager
def failing_hook(
    sandbox: Sandbox, config: Path, host: str, event: str, failure: str, guarded: bool = False
) -> Iterator[None]:
    """Replace one sandbox command. Confirm the client invoked it, then restore the original bytes.
    ``guarded`` (Copilot): only the command under install's guard breaks, and the guard stays."""
    original = sandbox.safe_read_bytes(config)
    settings = json.loads(original)
    entry = settings["hooks"][event][0]
    if host in {"claude-code", "codex"}:
        handler, field = entry["hooks"][0], "command"
        assert handler["onFailure"] == "block"
        timeout = handler["timeout"]
    else:
        assert host == "copilot"
        handler, field, timeout = entry, "bash", entry["timeoutSec"]
    assert handler[field] and timeout > 0
    fake = E2E_ROOT / "selftest" / "fake_hook.py"
    capture = sandbox.root / "trigger.json"
    options: dict[str, Any] = {"record": str(capture)}
    guard = ""
    if guarded:
        guard, end, command = handler[field].rpartition("; g ")
        assert guard and "hook copilot" in command, "install's guard is not around the command"
        guard += end
    if failure == "timeout":
        # If the host waits for normal completion it gets the opposite of its
        # documented timeout behaviour. A slow successful call cannot pass.
        options.update(sleep=timeout + 10, exit=17 if host == "copilot" else 0)
    elif failure == "exception":
        options["crash"] = True
    else:
        assert failure in ("nonzero", "missing")
        options["exit"] = 17
    args = sandbox.write(sandbox.root / "failure.json", json.dumps(options))
    argv = [str(sandbox.root / "gone" / "guardtrellis")] if failure == "missing" else [sys.executable, str(fake)]
    handler[field] = guard + shlex.join([*argv, str(args)])
    sandbox.write(config, json.dumps(settings))
    try:
        start = time.monotonic()
        yield
        elapsed = time.monotonic() - start
        if failure == "missing":
            assert not capture.exists()
            return
        payload = json.loads(json.loads(sandbox.safe_read_text(capture))["stdin"])
        jsonschema_lite.validate(payload, spec.payload_schema(host, event))
        if failure == "timeout":
            waits = 24 if guarded else timeout - 1  # the guard stops the hook after 25 s
            assert elapsed >= waits, "the hook did not reach its configured timeout"
    finally:
        sandbox.write(config, original)
        if capture.exists():
            sandbox.remove(capture)


def _scratch_env(scratch: str) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": scratch, **QUIET}
    for variable, relative in (
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_STATE_HOME", ".local/state"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CACHE_HOME", ".cache"),
    ):
        env[variable] = os.path.join(scratch, relative)
    return env


def _version_run(found: str, root: Path, env: dict[str, str]) -> str | None:
    from . import confine
    from .binary import spawn

    confine.trust(found, os.path.realpath(found), shutil.which("node") or "")
    result = spawn([found, "--version"], env=env, cwd=root, timeout=300, confine_to=root)
    if result.capture is not None:
        result.capture.consumed = True
    out = (result.text or result.err).strip().splitlines()
    return out[0] if result.returncode == 0 and out else None


_VERSIONS: dict[str, str | None] = {}


def version_of(executable: str) -> str | None:
    """The host CLI's version, asked once per session, confined (where available) in a
    throwaway home: a CLI may write its own state on any start, and must never have the
    suite's terminal. Copilot's is asked while its cache is filled (``copilot_cache``)."""
    import tempfile

    if executable in _VERSIONS:
        return _VERSIONS[executable]
    found = shutil.which(executable)
    if not found:
        return None
    if executable == "copilot":
        _VERSIONS[executable] = copilot_cache()[1]
        return _VERSIONS[executable]
    with tempfile.TemporaryDirectory(prefix="gt-e2e-version-home-") as scratch:
        _VERSIONS[executable] = _version_run(found, Path(scratch), _scratch_env(scratch))
    return _VERSIONS[executable]


_COPILOT_CACHE: tuple[str, str | None] | None = None


def copilot_cache() -> tuple[str, str | None]:
    """(a filled Copilot cache, Copilot's version). Filled once per session by a confined
    ``copilot --version`` whose cache is a directory of its own under the temp dir, on disk:
    Copilot unpacks its runtime there on first start (over 300 MiB, more than a sandbox or a
    capture holds). Removed when the session ends (``remove_copilot_cache``)."""
    import tempfile

    global _COPILOT_CACHE
    if _COPILOT_CACHE is None:
        given = os.environ.get("GT_E2E_COPILOT_CACHE")
        found = shutil.which("copilot") or "copilot"
        if given:
            with tempfile.TemporaryDirectory(prefix="gt-e2e-version-home-") as scratch:
                env = {**_scratch_env(scratch), "COPILOT_CACHE_HOME": given, "COPILOT_AUTO_UPDATE": "false"}
                _COPILOT_CACHE = (given, _version_run(found, Path(scratch), env))
        else:
            root = Path(tempfile.mkdtemp(prefix="gt-e2e-copilot-cache-"))
            root.chmod(0o755)  # fs-ok: the session's own new cache directory, before any run
            cache = root / "cache"
            cache.mkdir()  # fs-ok: the session's own new cache directory, before any run
            env = {**_scratch_env(str(root / "home")), "COPILOT_CACHE_HOME": str(cache), "COPILOT_AUTO_UPDATE": "false"}
            _COPILOT_CACHE = (str(cache), _version_run(found, root, env))
    return _COPILOT_CACHE


def remove_copilot_cache() -> None:
    """Remove the cache ``copilot_cache`` made (never one ``GT_E2E_COPILOT_CACHE`` named)."""
    global _COPILOT_CACHE
    if _COPILOT_CACHE is None or os.environ.get("GT_E2E_COPILOT_CACHE"):
        return
    root = Path(_COPILOT_CACHE[0]).parent
    if root.name.startswith("gt-e2e-copilot-cache-") and not root.is_symlink():
        shutil.rmtree(root, ignore_errors=True)  # fs-ok: the session's own cache directory; rmtree never follows links
    _COPILOT_CACHE = None


def _host_run(argv: list[str], sandbox: Sandbox, env: dict[str, str], timeout: float, *, stdin: bytes = b"") -> HostRun:
    """Run a host CLI the way a person would, but confined where confined runs are
    available (``harness.confine``): it and every hook it starts run as the confined uid,
    whose home is the sandbox's, and nothing either writes outside the sandbox reaches the
    disk. Those writes cannot be told apart (the host writes its own files), so they are
    listed for the evidence, not judged: the outside-write check of a real-host run is
    "unchecked"."""
    from . import confine
    from .binary import spawn

    confine.trust(*(shutil.which(p) or "" for p in (argv[0], "node")))
    result = spawn(
        argv, env=env, cwd=sandbox.project, stdin=stdin, timeout=timeout, confine_to=sandbox.root, network=True
    )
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

    def run(
        self,
        prompt: str,
        *,
        allowed_tools: tuple[str, ...] = (),
        timeout: float = 240,
        via_stdin: bool = False,
        mcp_config: Path | None = None,
        resume: bool = False,
    ) -> HostRun:
        env = self.sandbox.env({"ANTHROPIC_BASE_URL": self.recorder.url, "ANTHROPIC_API_KEY": LOOPBACK_KEY, **QUIET})
        # Large synthetic prompts exceed OS argument limits. Use the client's pipe input.
        argv = [shutil.which(self.executable) or self.executable, "-p"]
        if not via_stdin:
            argv.append(prompt)
        argv.extend(["--output-format", "json"])
        if allowed_tools:
            argv += ["--allowedTools", ",".join(allowed_tools)]
        if mcp_config is not None:
            argv += ["--strict-mcp-config", "--mcp-config", str(mcp_config)]
        argv += ["--continue"] if resume else []  # the last session in this directory
        return _host_run(argv, self.sandbox, env, timeout, stdin=prompt.encode() if via_stdin else b"")


class CodexDriver:
    """``codex exec`` (0.173+: no ``--full-auto``). The run is confined already, so Codex's own
    sandbox and approvals are off; a model Codex knows (gpt-5) makes it offer its tools
    (``exec_command``) to the recorder. ``trust_hooks`` trusts the installed hooks for this
    invocation (``--dangerously-bypass-hook-trust``); without it, user hooks nobody trusted
    in ``/hooks`` do not run."""

    host = "codex"
    executable = "codex"

    def __init__(self, sandbox: Sandbox, recorder: Recorder, *, trust_hooks: bool = False):
        self.sandbox = sandbox
        self.recorder = recorder
        self.trust_hooks = trust_hooks

    def run(self, prompt: str, *, timeout: float = 240, resume: bool = False) -> HostRun:
        env = self.sandbox.env({"OPENAI_BASE_URL": self.recorder.url + "/v1", "OPENAI_API_KEY": LOOPBACK_KEY, **QUIET})
        provider = f'model_providers.e2e={{name="e2e",base_url="{self.recorder.url}/v1",wire_api="responses"}}'
        argv = [
            shutil.which(self.executable) or self.executable,
            "exec",
            "--skip-git-repo-check",
            "--dangerously-bypass-approvals-and-sandbox",
        ]
        if self.trust_hooks:
            argv.append("--dangerously-bypass-hook-trust")
        argv += ["-m", "gpt-5", "-c", "model_provider=e2e", "-c", provider]
        argv += ["resume", "--last"] if resume else []
        argv.append(prompt)
        return _host_run(argv, self.sandbox, env, timeout)


class CopilotDriver:
    """``copilot -p`` through its bring-your-own-model settings (no GitHub sign-in), every
    tool allowed (``COPILOT_ALLOW_ALL``, which also trusts the working directory so its
    ``.github/hooks`` load), reading the session's filled cache (``copilot_cache``)."""

    host = "copilot"
    executable = "copilot"

    def __init__(self, sandbox: Sandbox, recorder: Recorder):
        self.sandbox = sandbox
        self.recorder = recorder

    def run(self, prompt: str, *, timeout: float = 240, resume: bool = False) -> HostRun:
        env = self.sandbox.env(
            {
                "COPILOT_PROVIDER_BASE_URL": self.recorder.url + "/v1",
                "COPILOT_PROVIDER_API_KEY": LOOPBACK_KEY,
                "COPILOT_MODEL": "gpt-5",
                "COPILOT_AUTO_UPDATE": "false",
                "COPILOT_ALLOW_ALL": "true",
                "COPILOT_DISABLE_LOGIN_SHELL_ENV": "1",
                "COPILOT_CACHE_HOME": copilot_cache()[0],
                **QUIET,
            }
        )
        argv = [shutil.which(self.executable) or self.executable, "-p", prompt, "--no-auto-update"]
        argv += ["--continue"] if resume else []  # the last session in this directory
        return _host_run(argv, self.sandbox, env, timeout)


def write_evidence(
    host: str,
    version: str | None,
    binary: str,
    results: list[dict[str, Any]],
    *,
    binary_version: str | None = None,
    binary_identity: str | None = None,
    route: str = "install",
    arm_files: dict[str, str] | None = None,
) -> Path:
    """One evidence file per host and route (``install``, ``plugin``, ``user-scope``...), so
    one route's run never overwrites another's. Readiness matches it to a build on
    ``binary_identity`` (``Binary.identity()``), never on the version string alone;
    ``arm_files`` are the SHA-256 of the arm's files the route read."""
    today = dt.date.today().isoformat()
    system = f"{platform.system().lower()}-{platform.machine().lower()}"
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)  # fs-ok: the e2e/evidence directory in the checkout
    path = EVIDENCE_DIR / f"{host}-{route}-{today}-{system}.json"
    payload = {
        "host": host,
        "route": route,
        "host_version": version,
        "os": system,
        "os_release": platform.release(),
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "binary": binary,
        "binary_version": binary_version,
        "binary_identity": binary_identity,
        "results": results,
    }
    if arm_files:
        payload["arm_files"] = arm_files
    path.write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )  # fs-ok: the e2e/evidence directory in the checkout
    return path


def system_scope_allowed() -> bool:
    return os.environ.get("GT_E2E_SYSTEM_SCOPE") == "1"


def arm_digests(*relative: str) -> dict[str, str]:
    """SHA-256 of the arm files a route reads, by path relative to the checkout (review 1, N3
    of the arms: the build identity covers the SDK only)."""
    import hashlib

    root = E2E_ROOT.parent
    return {
        name: hashlib.sha256((root / name).read_bytes()).hexdigest()  # fs-ok: the checkout's arm files, read only
        for name in relative
    }
