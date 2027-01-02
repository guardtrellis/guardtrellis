"""The binary under test, how to run it, and which of its commands exist yet.

``--binary`` takes a path to a frozen binary or release candidate, or a command line. With
none, the suite uses ``uv run --frozen --project sdk guardtrellis`` (``--frozen``: never
re-lock). A ``uv run ... guardtrellis``
command line is resolved once, before any test, to the console script it would run, so
each hook call costs one process and ``install`` sees a real absolute path, as it would
for an installed binary.

Feature probes run each command once in a throwaway sandbox. Every Wave 1 command is
required: a test of a command that is missing or cannot run fails (``--e2e-allow-missing``,
never used in CI, makes it a skip instead).
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import REPO_ROOT, jsonutil
from .sandbox import Sandbox, make_sandbox, remove_sandbox

DEFAULT_BINARY = f"uv run --frozen --project {REPO_ROOT / 'sdk'} guardtrellis"
_WHICH = "import shutil, sys; sys.stdout.write(shutil.which('guardtrellis') or '')"
HOSTS = ("claude-code", "codex", "copilot", "cursor")


@dataclass
class Result:
    argv: list[str]
    returncode: int | None
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)
    timed_out: bool = False
    duration_ms: float = 0.0
    spawn_error: str | None = None
    capture: Any = field(default=None, repr=False)  # confine.Capture of a confined run

    @property
    def text(self) -> str:
        return self.stdout.decode("utf-8", errors="replace")

    @property
    def err(self) -> str:
        return self.stderr.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return jsonutil.loads(self.stdout)

    def json_object(self) -> dict[str, Any] | None:
        """stdout as exactly one JSON object, or None."""
        try:
            value = jsonutil.loads(self.stdout)
        except (UnicodeDecodeError, ValueError):
            return None
        return value if isinstance(value, dict) else None


def confinement_available() -> bool:
    """Whether runs given ``confine_to`` are confined (``harness.confine``)."""
    from . import confine

    return confine.available()


def spawn(
    argv: Sequence[str] | str,
    *,
    env: Mapping[str, str],
    cwd: Path,
    stdin: bytes = b"",
    timeout: float = 60.0,
    shell: bool = False,
    nonblocking_stdout: bool = False,
    read_delay: float = 0.0,
    confine_to: Path | None = None,
    network: bool = False,
) -> Result:
    """Run one process the way a host does: stdin written then closed, both streams
    captured, a hard timeout that kills it. Its stdin, stdout and stderr are always pipes and
    it starts a new session, so it never has the suite's terminal. A host that stops reading early (the event
    was too big) gets a broken pipe, which is ignored as hosts ignore it.

    ``nonblocking_stdout`` gives the child a stdout pipe in non-blocking mode, as a host
    that shares its own non-blocking pipe does, and starts reading it only once the child
    has exited or ``read_delay`` seconds have passed, so a large answer meets a full pipe.
    Reading stops at the timeout, which kills the child.

    ``confine_to`` (a scenario's root) runs the process confined where that is available
    (``harness.confine``): as an unprivileged uid in a namespace whose every filesystem is
    an overlay, so whatever it writes outside ``confine_to`` is captured, reported in
    ``Result.capture`` and never reaches the disk. It also gets its own network namespace
    with only loopback, unless ``network`` (real-host CLIs, which need the recorder). Either
    way ``confine_to`` is marked tainted: the harness edits it only confined from then on."""
    capture_dir = None
    outer_timeout = timeout
    if confine_to is not None:
        from . import confine

        confine.taint(confine_to)
    if confine_to is not None and not isinstance(argv, str) and confinement_available():
        from . import confine

        argv, capture_dir = confine.wrap(list(argv), confine_to, dict(env), cwd, timeout, network=network)
        outer_timeout = timeout + 60  # the wrapper enforces ``timeout`` itself
    result = _spawn(argv, env, cwd, stdin, outer_timeout, shell, nonblocking_stdout, read_delay)
    if capture_dir is not None:
        result = _confined_result(result, capture_dir)
    return result


def _confined_result(result: Result, capture_dir: Path) -> Result:
    from . import confine

    capture = confine.collect(capture_dir)
    manifest = capture.manifest
    result.capture = capture
    if capture.error:
        result.returncode = None
        result.spawn_error = f"confinement: {capture.error}"
        return result
    if "timed_out" in manifest:
        result.timed_out = bool(manifest["timed_out"]) or result.timed_out
        result.returncode = None if result.timed_out else manifest.get("returncode")
        result.duration_ms = float(manifest.get("duration_ms", result.duration_ms))
    return result


def _spawn(
    argv: Sequence[str] | str,
    env: Mapping[str, str],
    cwd: Path,
    stdin: bytes,
    timeout: float,
    shell: bool,
    nonblocking_stdout: bool,
    read_delay: float,
) -> Result:
    if nonblocking_stdout:
        return _spawn_nonblocking(argv, env=env, cwd=cwd, stdin=stdin, timeout=timeout, read_delay=read_delay)
    start = time.perf_counter()
    args = argv if isinstance(argv, str) else list(argv)
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env),
            cwd=cwd,
            shell=shell,
            start_new_session=True,  # never the suite's controlling terminal (e2e review 5, B1)
        )
    except OSError as error:
        return Result(
            [str(a) for a in ([args] if isinstance(args, str) else args)],
            None,
            b"",
            b"",
            False,
            0.0,
            type(error).__name__,
        )
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        timed_out = True
    except BrokenPipeError:
        out, err = proc.communicate()
        timed_out = False
    duration = (time.perf_counter() - start) * 1000
    shown = [args] if isinstance(args, str) else [str(a) for a in args]
    return Result(shown, None if timed_out else proc.returncode, out, err, timed_out, duration)


def _spawn_nonblocking(
    argv: Sequence[str] | str, *, env: Mapping[str, str], cwd: Path, stdin: bytes, timeout: float, read_delay: float
) -> Result:
    import threading

    start = time.perf_counter()
    args = argv if isinstance(argv, str) else list(argv)
    shown = [args] if isinstance(args, str) else [str(a) for a in args]
    read_end, write_end = os.pipe()
    os.set_blocking(write_end, False)
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=write_end,
            stderr=subprocess.PIPE,
            env=dict(env),
            cwd=cwd,
            start_new_session=True,  # never the suite's controlling terminal
        )
    except OSError as error:
        os.close(read_end)
        os.close(write_end)
        return Result(shown, None, b"", b"", False, 0.0, type(error).__name__)
    os.close(write_end)
    errors: list[bytes] = []

    def feed() -> None:
        try:
            assert proc.stdin is not None
            proc.stdin.write(stdin)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    def drain_stderr() -> None:
        assert proc.stderr is not None
        errors.append(proc.stderr.read())

    threads = [threading.Thread(target=feed, daemon=True), threading.Thread(target=drain_stderr, daemon=True)]
    for thread in threads:
        thread.start()
    # Let the child fill the pipe: read only once it has exited, or after read_delay.
    deadline = start + timeout
    waited_until = time.perf_counter() + read_delay
    while proc.poll() is None and time.perf_counter() < waited_until:
        time.sleep(0.02)
    import select

    chunks = []
    timed_out = False
    with os.fdopen(read_end, "rb", buffering=0) as reader:
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([reader], [], [], min(remaining, 0.5))
            if not ready:
                continue
            chunk = reader.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
    code: int | None
    try:
        code = None if timed_out else proc.wait(timeout=max(0.1, deadline - time.perf_counter()))
    except subprocess.TimeoutExpired:
        timed_out = True
        code = None
    if timed_out:
        proc.kill()
        proc.wait()
    for thread in threads:
        thread.join(timeout=5)
    duration = (time.perf_counter() - start) * 1000
    return Result(shown, code, b"".join(chunks), b"".join(errors), timed_out, duration)


@dataclass
class Binary:
    argv: list[str]
    label: str
    features: dict[str, bool] = field(default_factory=dict)
    version_info: dict[str, Any] | None = None
    _identity: str | None = field(default=None, repr=False)

    @classmethod
    def resolve(cls, spec: str | None) -> Binary:
        text = spec or DEFAULT_BINARY
        parts = shlex.split(text, posix=os.name != "nt")
        if len(parts) == 1:
            path = Path(parts[0])
            found = path if path.exists() else (Path(shutil.which(parts[0]) or parts[0]))
            return cls([str(found.resolve()) if found.exists() else parts[0]], text)
        if Path(parts[0]).name in ("uv", "uv.exe") and "run" in parts and parts[-1] == "guardtrellis":
            probe = [*parts[:-1], "python", "-c", _WHICH]
            proc = subprocess.run(probe, capture_output=True, text=True, timeout=900, check=False)
            script = proc.stdout.strip()
            if proc.returncode != 0 or not script:
                raise RuntimeError(f"could not resolve {text!r}: {proc.stderr.strip()[-400:]}")
            return cls([script], text)
        return cls(parts, text)

    def run(
        self,
        args: Sequence[str],
        sandbox: Sandbox,
        *,
        stdin: bytes = b"",
        cwd: Path | None = None,
        timeout: float = 120.0,
        env: Mapping[str, str] | None = None,
    ) -> Result:
        return spawn(
            [*self.argv, *args],
            env=env if env is not None else sandbox.env(),
            cwd=cwd or sandbox.project,
            stdin=stdin,
            timeout=timeout,
            confine_to=sandbox.root,
        )

    def identity(self) -> str | None:
        """What this build is, for matching real-host evidence (the version string is the
        same for every development build):

        - a frozen binary: ``sha256:<digest of the file>``;
        - a Python console script: the ``guardtrellis`` package its interpreter imports.
          In a git checkout, ``git:<commit>``, with ``+dirty:<digest>`` of the package's
          files when the checkout has changes under it; elsewhere ``tree:<digest>``.

        None when it cannot be told (another command line): such a build matches no
        evidence."""
        if self._identity is None:
            self._identity = _build_identity(self.argv) or ""
        return self._identity or None

    def command_line(self, args: Sequence[str]) -> str:
        """A shell command line, as a host config holds it."""
        return shlex.join([*self.argv, *args]) if os.name != "nt" else subprocess.list2cmdline([*self.argv, *args])

    # --- Feature probes -----------------------------------------------------------------

    def probe(self, parent: Path) -> dict[str, bool]:
        from . import payloads

        sandbox = make_sandbox(parent)
        try:
            found: dict[str, bool] = {}
            version = self.run(["version", "--json"], sandbox, timeout=60)
            info = version.json_object() if version.returncode == 0 else None
            found["version"] = bool(info and isinstance(info.get("protocols"), list))
            self.version_info = info
            request = {
                "text": "hello",
                "stage": "input",
                "profile": "secrets",
                "formattedPhones": False,
                "connectionStrings": False,
                "stripeKeys": False,
                "literals": [],
            }
            check = self.run(["check", "--protocol", "1"], sandbox, stdin=json.dumps(request).encode())
            answer = check.json_object() if check.returncode == 0 else None
            found["check_protocol"] = bool(answer and answer.get("version") == 1)
            for host in HOSTS:
                event, payload = payloads.benign_probe(host, sandbox)
                args = ["hook", host, "--protocol", "1", *(["--event", event] if host == "copilot" else [])]
                result = self.run(args, sandbox, stdin=json.dumps(payload).encode())
                found[f"hook:{host}"] = result.returncode == 0 and result.json_object() is not None
                dry = self.run(["install", host, "--scope", "project", "--dry-run"], sandbox)
                found[f"install:{host}"] = dry.returncode == 0
            found["uninstall"] = (
                self.run(["uninstall", "claude-code", "--scope", "project", "--dry-run"], sandbox).returncode == 0
            )
            found["upgrade"] = self.run(["upgrade", "--dry-run"], sandbox).returncode == 0
            doctor = self.run(["doctor", "--json"], sandbox)
            report = doctor.json_object() if doctor.returncode in (0, 1) else None
            found["doctor"] = report is not None
            checks = {c.get("name"): c for c in (report or {}).get("checks", []) if isinstance(c, dict)}
            config = checks.get("config", {})
            found["config"] = bool(config) and "not in this build" not in str(config.get("message", ""))
            found["audit"] = "audit" in checks
            helped = self.run(["fingerprint", "--help"], sandbox)
            found["fingerprint"] = helped.returncode == 0 and b"fingerprint" in helped.stdout
            self.features = found
            return found
        finally:
            remove_sandbox(sandbox)

    def has(self, feature: str) -> bool:
        return self.features.get(feature, False)


def _digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:  # fs-ok: the binary under test itself, hashed for its identity
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _digest_tree(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(_digest_file(path).encode() + b"\n")
    return digest.hexdigest()


def _git(directory: Path, *args: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(directory), *args], capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


_FIND_PACKAGE = (
    "import importlib.util, sys; s = importlib.util.find_spec('guardtrellis'); "
    "sys.stdout.write(s.origin if s and s.origin else '')"
)


def _build_identity(argv: Sequence[str]) -> str | None:
    if len(argv) != 1 or not Path(argv[0]).is_file():
        return None
    executable = Path(argv[0])
    with executable.open("rb") as handle:  # fs-ok: the binary under test itself, hashed for its identity
        head = handle.read(512)
    if not head.startswith(b"#!"):
        return f"sha256:{_digest_file(executable)}"
    interpreter = shlex.split(head[2:].splitlines()[0].decode("utf-8", errors="replace").strip())
    if not interpreter:
        return None
    import tempfile

    # The binary's interpreter is asked where its package is, confined (it would otherwise
    # run the venv's site hooks as root, unconfined).
    with tempfile.TemporaryDirectory(prefix="gt-e2e-identity-") as scratch:
        root = Path(scratch)
        result = spawn(
            [*interpreter, "-I", "-c", _FIND_PACKAGE],
            env={"PATH": "/usr/bin:/bin", "HOME": scratch},
            cwd=root,
            timeout=120,
            confine_to=root,
        )
        if result.capture is not None:
            result.capture.consumed = True
        found = result.text.strip() if result.returncode == 0 else ""
    if not found:
        return None
    package = Path(found).resolve().parent
    commit = _git(package, "rev-parse", "HEAD")
    if commit is None:
        return f"tree:{_digest_tree(package)}"
    changed = _git(package, "status", "--porcelain", "--untracked-files=all", "--", ".")
    return f"git:{commit}" + (f"+dirty:{_digest_tree(package)[:16]}" if changed else "")


def python_for_scripts() -> str:
    return sys.executable
