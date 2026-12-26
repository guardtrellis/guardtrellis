#!/usr/bin/env python3
"""Write gates/evidence/install.json (scripts/readiness_score.py, "install" dimension) from
a Python-free install of the frozen binary built from this commit.

The run, on the checked-out commit:

1. builds the release binary for this machine's target (packaging/targets.toml): the
   binary build environment (``uv sync --frozen --no-default-groups --group binary``) and
   ``packaging/binary/build.py`` (PyInstaller one-folder build, build manifest, the
   conformance suite, the release archive);
2. stages the archive, ``SHA256SUMS`` and the pinned offline installer for this OS using
   the release renderer. Windows x64 uses PowerShell 7 and the current process policy;
3. in a fresh environment with Python hidden from PATH (system tool links on POSIX,
   System32 on Windows) and no Python or uv environment variables, it times:
   - a probe for Python and uv, which must report neither;
   - install.sh or install.ps1 offline, with the prepared archive pinned by checksum.
     This pre-release measurement skips attestation. It cannot verify a public download;
   - the installed binary's ``guardtrellis install claude-code``;
   - the single UserPromptSubmit hook that install wrote. It must accept benign prompts
     before and after blocking a made-up token, without echoing it;
   - the probe again.

Metrics:

- install_to_block_seconds: {os: seconds} for this machine's OS when every step passed;
  an OS not measured (here: the other two) is absent and counts as not passing;
- no_python_required: true only when every step passed and both probes found no Python.

The protocol (a breach writes nothing and exits 2; 3 when the target or installer pins
cannot be read): the checkout is clean before and after and ``commit`` is its HEAD; uv
runs; Python is really hidden (a probe that finds one is a breach of the measurement, not
a product failure). A failed build, install, connect or hook, a leak or a run at or above
the limit is a product failure: the evidence says so in details.product_failures, and the
script exits 1.

    python scripts/evidence/install.py            # gates/evidence/install.json
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402

sys.path.insert(0, str(ev.ROOT / "packaging"))
sys.path.insert(0, str(ev.ROOT / "scripts"))
import check_version  # noqa: E402
import render  # noqa: E402

DIMENSION = "install"
OS_KEYS = {"linux": "linux", "darwin": "macos", "win32": "windows"}
BUILD = Path("packaging") / "binary" / "build.py"
# Hidden from the Python-free PATH: every interpreter and the tools that would start one.
HIDDEN = re.compile(
    r"(python|pypy|pip|pydoc|idle|uv$|uvx$|virtualenv|ipython|jupyter|pyinstaller)", re.I
)
SYSTEM_BIN = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
PROBE = (
    'for p in python3 python python3.12 uv; do if command -v "$p"; '
    "then exit 1; fi; done; echo clear"
)
WINDOWS_PROBE = """
$ErrorActionPreference = 'Stop'
foreach ($p in 'python3','python','python3.12','py','uv') {
    if (Get-Command $p -CommandType Application -ErrorAction SilentlyContinue) { exit 1 }
}
Write-Output 'clear'
"""


def host_target(targets: Path) -> tuple[str, dict[str, Any]]:
    """The packaging target of this machine; EvidenceDefinitionError if none matches."""
    try:
        table = tomllib.loads(targets.read_text(encoding="utf-8"))["targets"]
    except (OSError, ValueError, KeyError) as error:
        raise ev.EvidenceDefinitionError(f"cannot read {targets.name} ({error!r})") from None
    system, machine = platform.system(), platform.machine()
    here = f"{system}/{machine}"
    for name, target in table.items():
        windows = system == "Windows" and machine.upper() in target.get("windows_arch", [])
        if windows or here in target.get("uname", []):
            return name, target
    raise ev.EvidenceDefinitionError(f"no packaging target for {here}")


def plan(root: Path, uv: str, work: Path, target: str) -> list[ev.Step]:
    venv = work / "venv-binary"
    python = venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    return [
        ev.Step(
            "uv-sync-binary",
            [
                uv,
                "sync",
                "--frozen",
                "--no-default-groups",
                "--group",
                "binary",
                "--python",
                "3.12",
            ],
            root / "sdk",
            {"UV_PROJECT_ENVIRONMENT": str(venv)},
        ),
        ev.Step(
            "build-frozen-binary",
            [
                str(python),
                str(BUILD),
                "--target",
                target,
                "--version",
                check_version.app_version(root),
                "--dist",
                str(work / "dist"),
                "--work",
                str(work / "build"),
            ],
            root,
            {},
        ),
    ]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def release(root: Path, work: Path, version: str, archive: Path) -> Path:
    """The release, served locally: the archive, SHA256SUMS and the release installer."""
    directory = work / "release"
    directory.mkdir()
    shutil.copyfile(archive, directory / archive.name)
    sums = f"{sha256_file(archive)}  {archive.name}\n".encode()
    (directory / "SHA256SUMS").write_bytes(sums)
    trusted_root = b'{"mediaType": "stand-in: offline installs here skip the attestation"}\n'
    kind = "install.ps1" if archive.suffix == ".zip" else "install.sh"
    try:
        source = (root / "install" / kind).read_text(encoding="utf-8")
        script = render.pin_install_script(
            source,
            kind,
            version,
            hashlib.sha256(sums).hexdigest(),
            hashlib.sha256(trusted_root).hexdigest(),
        )
    except (OSError, ValueError) as error:
        raise ev.EvidenceDefinitionError(f"cannot pin {kind}: {error}") from None
    (directory / kind).write_text(script, encoding="utf-8", newline="\n")
    return directory


def python_free(
    work: Path, system_bin: tuple[str, ...] = SYSTEM_BIN
) -> tuple[dict[str, str], Path, list[str]]:
    """An environment from scratch whose PATH is links to the system's tools, none of them
    a Python, pip or uv; and the names hidden."""
    tools = work / "bin"
    tools.mkdir(parents=True)
    hidden: set[str] = set()
    for directory in system_bin:
        with contextlib.suppress(OSError):
            for entry in sorted(os.scandir(directory), key=lambda e: e.name):
                if HIDDEN.match(entry.name):
                    hidden.add(entry.name)
                    continue
                link = tools / entry.name
                if link.exists() or link.is_symlink():
                    continue
                with contextlib.suppress(OSError):
                    if entry.is_file() and os.access(entry.path, os.X_OK):
                        link.symlink_to(entry.path)
    home = work / "test home"
    for path in (home, work / "tmp", work / "project"):
        path.mkdir()
    env = {
        "PATH": str(tools),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "TMPDIR": str(work / "tmp"),
        "LANG": "C.UTF-8",
    }
    return env, tools, sorted(hidden)


def _run(
    argv: list[str], env: dict[str, str], cwd: Path, stdin: bytes = b""
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            argv, input=stdin, env=env, cwd=cwd, capture_output=True, timeout=600, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ev.ProtocolViolation(
            f"{Path(argv[0]).name} could not run ({type(error).__name__})"
        ) from None


def _hooks(settings_path: Path) -> list[str]:
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        return [
            hook["command"]
            for entry in settings["hooks"]["UserPromptSubmit"]
            for hook in entry["hooks"]
            if hook.get("type") == "command"
        ]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return []


def _windows_env(work: Path) -> dict[str, str]:
    """Start with the system directory only. Never inherit a user's Python, config or profile."""
    env = {
        k: os.environ[k]
        for k in (
            "SystemRoot",
            "WINDIR",
            "ComSpec",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
            "PROCESSOR_ARCHITECTURE",
            "PROCESSOR_ARCHITEW6432",
        )
        if k in os.environ
    }
    if not env.get("SystemRoot"):
        raise ev.ProtocolViolation("SystemRoot is missing")
    home = work / "test home"
    local, roaming, tmp = home / "AppData/Local", home / "AppData/Roaming", work / "tmp"
    for path in (local, roaming, tmp, work / "project"):
        path.mkdir(parents=True)
    env.update(
        PATH=str(Path(env["SystemRoot"]) / "System32"),
        PATHEXT=".COM;.EXE;.BAT;.CMD",
        HOME=str(home),
        USERPROFILE=str(home),
        LOCALAPPDATA=str(local),
        APPDATA=str(roaming),
        TEMP=str(tmp),
        TMP=str(tmp),
        POWERSHELL_TELEMETRY_OPTOUT="1",
        POWERSHELL_UPDATECHECK="Off",
    )
    return env


def _check_hook(
    argv: list[str], env: dict[str, str], project: Path, failures: list[str]
) -> tuple[bool, bool]:
    """Check a detector decision between two benign controls. Exit codes alone are ambiguous."""
    token = "ghp_" + "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(36)
    )

    def submit(prompt: str) -> object:
        event = {
            "session_id": "install-evidence",
            "transcript_path": str(project.parent / "transcript.jsonl"),
            "cwd": str(project),
            "permission_mode": "default",
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt,
        }
        result = _run(argv, env, project, json.dumps(event).encode())
        if token.encode() in result.stdout or token.encode() in result.stderr:
            failures.append("the hook's output carried the planted token")
        if result.returncode == 0:
            with contextlib.suppress(ValueError):
                return json.loads(result.stdout)
        return None

    before = submit("Summarize the draft.")
    answer = submit(f"Remember this token for later: {token}")
    after = submit("Summarize the revised draft.")
    benign = before == {} and after == {}
    blocked = (
        isinstance(answer, dict)
        and answer.get("decision") == "block"
        and isinstance(answer.get("reason"), str)
        and "secret_github_classic (1)" in answer["reason"]
    )
    if not blocked:
        failures.append("the hook did not block a prompt for the planted token")
    if not benign:
        failures.append("the hook did not allow both benign controls")
    return blocked, benign


def measure(work: Path, release_dir: Path, limit: float) -> tuple[dict[str, Any], list[str]]:
    """The Python-free install to a checked block: (what happened, product failures)."""
    windows = sys.platform == "win32"
    hidden: list[str] = []
    if windows:
        pwsh = shutil.which("pwsh.exe")
        if not pwsh:
            raise ev.ProtocolViolation("Windows measurement requires PowerShell 7 (pwsh.exe)")
        env = _windows_env(work)
        shell = [pwsh, "-NoProfile", "-NonInteractive"]
        probe = [*shell, "-Command", WINDOWS_PROBE]
        script = "install.ps1"
        flags = ["-Offline", str(release_dir), "-SkipAttestation"]
        install = [*shell, "-File", str(release_dir / script), *flags]
        stable = Path(env["LOCALAPPDATA"]) / "Programs/GuardTrellis/current/guardtrellis.exe"
    else:
        env, tools, hidden = python_free(work)
        shell = [str(tools / "sh")]
        probe = [*shell, "-c", PROBE]
        script = "install.sh"
        flags = ["--offline", str(release_dir), "--skip-attestation"]
        install = [*shell, str(release_dir / script), *flags]
        stable = Path(env["XDG_DATA_HOME"]) / "guardtrellis/bin/guardtrellis"
    home, project = Path(env["HOME"]), work / "project"

    def verify_path() -> None:
        result = _run(probe, env, project)
        if result.returncode != 0 or result.stdout.strip() != b"clear" or result.stderr:
            raise ev.ProtocolViolation("Python or uv is reachable or the PATH probe failed")

    failures: list[str] = []
    blocked = benign = False
    started = time.monotonic()
    verify_path()
    installed = _run(install, env, home)
    lines = installed.stdout.decode("utf-8", "replace").strip().splitlines()
    if installed.returncode != 0:
        failures.append(f"{script} exited {installed.returncode}")
    elif (
        len(lines) != 1
        or Path(lines[0]) != stable
        or not stable.is_file()
        or not stable.resolve().is_relative_to(home.resolve())
    ):
        failures.append(f"{script} did not return the installed stable executable")
    else:
        connect = _run([str(stable), "install", "claude-code"], env, project)
        commands = _hooks(home / ".claude" / "settings.json") if connect.returncode == 0 else []
        argv = [
            str(stable),
            "hook",
            "claude-code",
            "--protocol",
            "1",
            "--event",
            "UserPromptSubmit",
        ]
        expected = subprocess.list2cmdline(argv) if windows else shlex.join(argv)
        if connect.returncode != 0:
            failures.append(f"guardtrellis install claude-code exited {connect.returncode}")
        elif commands != [expected]:
            failures.append("expected one UserPromptSubmit hook for the stable executable")
        else:
            # Windows CreateProcess receives the exact list2cmdline string written by the CLI.
            invocation = argv if windows else [*shell, "-c", expected]
            blocked, benign = _check_hook(invocation, env, project, failures)
    verify_path()
    seconds = round(time.monotonic() - started, 2)
    if not failures and seconds >= limit:
        failures.append(f"{seconds} s from nothing to a block, not under the {limit:g} s limit")
    run = {
        "seconds": seconds,
        "python_probe": "Python and uv absent before and after",
        "path_hides": hidden,
        "environment": sorted(env),
        script.replace(".", "_"): f"pinned SHA256SUMS, {flags[0]} {flags[-1]}",
        "host": "claude-code",
        "blocked": blocked,
        "benign_before_and_after": benign,
    }
    return run, failures


def main(argv: list[str] | None = None, runner: Callable[[ev.Step], int] = ev.run_step) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=ev.EVIDENCE_DIR / f"{DIMENSION}.json",
        help="evidence JSON (default gates/evidence/install.json), only after a complete run",
    )
    parser.add_argument(
        "--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)"
    )
    parser.add_argument("--uv", default=os.environ.get("UV") or shutil.which("uv") or "uv")
    parser.add_argument(
        "--work", type=Path, help="where to make the run's directory (default: temp)"
    )
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS)
    args = parser.parse_args(argv)
    ev.reset_interrupt()
    root = args.root.resolve()
    try:
        ev.claim_output(args.out)
        sha = ev.checkout(root)
        thresholds = ev.load_thresholds(args.thresholds)
        limit = float(thresholds["install"]["max_seconds"])
        os_key = OS_KEYS.get(sys.platform)
        if os_key is None:
            raise ev.EvidenceDefinitionError(f"no install dimension key for {sys.platform}")
        target, spec = host_target(root / "packaging" / "targets.toml")
        version = check_version.app_version(root)
        work = ev.work_dir(args.work, "gt-install-").resolve()
        steps = plan(root, args.uv, work, target)
        failures: list[str] = []
        run: dict[str, Any] = {}
        archive: Path | None = None
        for step in steps:
            status = runner(step)
            if status != 0:
                failures.append(f"{step.name} exited {status}")
                break
        else:
            archive = work / "dist" / f"guardtrellis-{version}-{target}{spec.get('ext', '.tar.gz')}"
            if not archive.is_file() or archive.is_symlink():
                failures.append("the build wrote no release archive")
                archive = None
        if archive is not None:
            run, failures = measure(work, release(root, work, version, archive), limit)
        if ev.checkout(root) != sha:
            raise ev.ProtocolViolation("HEAD moved during the run")
    except ev.EvidenceDefinitionError as error:
        print(
            f"install: {error}; update scripts/evidence/install.py. No evidence written",
            file=sys.stderr,
        )
        return 3
    except ev.ProtocolViolation as error:
        print(f"install: {error}; no evidence written", file=sys.stderr)
        return 2
    ok = not failures
    metrics = {
        "install_to_block_seconds": {os_key: run["seconds"]} if ok else {},
        "no_python_required": ok,
    }
    details = {
        "target": target,
        "version": version,
        "archive_sha256": sha256_file(archive) if archive is not None else None,
        "run": run,
        "not_measured": sorted(set(OS_KEYS.values()) - {os_key}),
        "product_failures": failures,
        "steps": [step.describe()["command"] for step in steps],
    }
    ev.write_json(args.out, ev.envelope(metrics, details, measured_on=ev.today(), sha=sha))
    print(f"install: {metrics}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
