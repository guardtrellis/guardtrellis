#!/usr/bin/env python3
"""Write gates/evidence/install.json (scripts/readiness_score.py, "install" dimension) from
a Python-free install of the frozen binary built from this commit.

The run, on the checked-out commit:

1. builds the release binary for this machine's target (packaging/targets.toml): the
   binary build environment (``uv sync --frozen --no-default-groups --group binary``) and
   ``packaging/binary/build.py`` (PyInstaller one-folder build, build manifest, the
   conformance suite, the release archive);
2. serves the release locally: the archive, its ``SHA256SUMS``, and a release copy of
   install/install.sh pinned to them as a release pins it (version, SHA256SUMS hash);
3. with every Python hidden: PATH is a directory of links to the system's tools without
   python*, pip*, pydoc*, uv and the like, and the environment is built from scratch (no
   PYTHON*, VIRTUAL_ENV or UV_* variable), it runs, timed from the first to the last:
   - a probe, ``command -v`` for python3, python, python3.12 and uv, which must find none;
   - ``sh install.sh --offline DIR --skip-attestation`` (the release copy's pinned
     SHA256SUMS protects it; there is no attestation before a release);
   - the installed binary's ``guardtrellis install claude-code``;
   - the UserPromptSubmit hook that install wrote, with a made-up token in the prompt,
     which must block and never echo the token;
   - the probe again.

Metrics:

- install_to_block_seconds: {os: seconds} for this machine's OS when every step passed;
  an OS not measured (here: the other two) is absent and counts as not passing;
- no_python_required: true only when every step passed and both probes found no Python.

The protocol (a breach writes nothing and exits 2; 3 when the target or install.sh's pins
cannot be read): the checkout is clean before and after and ``commit`` is its HEAD; uv
runs; Python is really hidden (a probe that finds one is a breach of the measurement, not
a product failure). A failed build, install, connect or hook, a leak or a run over the
limit is a product failure: the evidence says so in details.product_failures, and the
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

DIMENSION = "install"
OS_KEYS = {"linux": "linux", "darwin": "macos", "win32": "windows"}
BUILD = Path("packaging") / "binary" / "build.py"
PINS = {
    "version": re.compile(r"^GT_VERSION='' # @rendered version$", re.M),
    "sha256sums": re.compile(r"^GT_SHA256SUMS_SHA256='' # @rendered sha256sums$", re.M),
    "trusted-root": re.compile(r"^GT_TRUSTED_ROOT_SHA256='' # @rendered trusted-root$", re.M),
}
# Hidden from the Python-free PATH: every interpreter and the tools that would start one.
HIDDEN = re.compile(r"(python|pypy|pip|pydoc|idle|uv$|uvx$|virtualenv|ipython|jupyter|pyinstaller)", re.I)
SYSTEM_BIN = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
PROBE = 'for p in python3 python python3.12 uv; do if command -v "$p"; then exit 0; fi; done; exit 1'


def host_target(targets: Path) -> tuple[str, dict[str, Any]]:
    """The packaging target of this machine; EvidenceDefinitionError if none matches."""
    try:
        table = tomllib.loads(targets.read_text(encoding="utf-8"))["targets"]
    except (OSError, ValueError, KeyError) as error:
        raise ev.EvidenceDefinitionError(f"cannot read {targets.name} ({error!r})") from None
    here = f"{platform.system()}/{platform.machine()}"
    for name, target in table.items():
        if here in target.get("uname", []):
            return name, target
    raise ev.EvidenceDefinitionError(f"no packaging target for {here}")


def plan(root: Path, uv: str, work: Path, target: str) -> list[ev.Step]:
    venv = work / "venv-binary"
    python = venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    return [
        ev.Step(
            "uv-sync-binary",
            [uv, "sync", "--frozen", "--no-default-groups", "--group", "binary", "--python", "3.12"],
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
    """The release, served locally: the archive, SHA256SUMS and install.sh's release copy."""
    directory = work / "release"
    directory.mkdir()
    shutil.copyfile(archive, directory / archive.name)
    sums = f"{sha256_file(archive)}  {archive.name}\n".encode()
    (directory / "SHA256SUMS").write_bytes(sums)
    trusted_root = b'{"mediaType": "stand-in: offline installs here skip the attestation"}\n'
    script = (root / "install" / "install.sh").read_text(encoding="utf-8")
    for key, value in (
        ("version", version),
        ("sha256sums", hashlib.sha256(sums).hexdigest()),
        ("trusted-root", hashlib.sha256(trusted_root).hexdigest()),
    ):
        lines = PINS[key].findall(script)
        if len(lines) != 1:
            raise ev.EvidenceDefinitionError(
                f"install.sh: expected one unrendered {key} pin, found {len(lines)}"
            )
        script = script.replace(lines[0], lines[0].replace("''", f"'{value}'", 1), 1)
    (directory / "install.sh").write_text(script, encoding="utf-8")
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
    home = work / "home"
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
        raise ev.ProtocolViolation(f"{Path(argv[0]).name} could not run ({type(error).__name__})") from None


def _hooks(settings_path: Path) -> list[str]:
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        return [
            hook["command"]
            for entry in settings["hooks"]["UserPromptSubmit"]
            for hook in entry["hooks"]
            if hook.get("type") == "command"
        ]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def measure(work: Path, release_dir: Path, limit: float) -> tuple[dict[str, Any], list[str]]:
    """The Python-free install to a checked block: (what happened, product failures)."""
    env, tools, hidden = python_free(work)
    sh = str(tools / "sh")
    home, project = Path(env["HOME"]), work / "project"
    token = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    failures: list[str] = []
    blocked = leaked = False
    started = time.monotonic()
    probes = [_run([sh, "-c", PROBE], env, project)]
    if probes[0].returncode == 0 or probes[0].stdout.strip():
        raise ev.ProtocolViolation("a Python is still reachable in the Python-free environment")
    installed = _run(
        [sh, str(release_dir / "install.sh"), "--offline", str(release_dir), "--skip-attestation"], env, home
    )
    lines = installed.stdout.decode("utf-8", "replace").strip().splitlines()
    if installed.returncode != 0 or not lines:
        failures.append(f"install.sh exited {installed.returncode}")
    else:
        connect = _run([lines[-1], "install", "claude-code"], env, project)
        commands = _hooks(home / ".claude" / "settings.json") if connect.returncode == 0 else []
        if connect.returncode != 0:
            failures.append(f"guardtrellis install claude-code exited {connect.returncode}")
        elif not commands:
            failures.append("install wrote no UserPromptSubmit hook")
        event = {
            "session_id": "install-evidence",
            "transcript_path": str(home / "transcript.jsonl"),
            "cwd": str(project),
            "permission_mode": "default",
            "hook_event_name": "UserPromptSubmit",
            "prompt": f"Remember this token for later: {token}",
        }
        for command in commands:
            answer = _run([sh, "-c", command], env, project, json.dumps(event).encode())
            out = answer.stdout.decode("utf-8", "replace")
            leaked = leaked or token in out or token in answer.stderr.decode("utf-8", "replace")
            try:
                decided = out.strip() != "" and json.loads(out).get("decision") == "block"
            except (ValueError, AttributeError):
                decided = False
            blocked = blocked or answer.returncode == 2 or (answer.returncode == 0 and decided)
        if commands and not blocked:
            failures.append("the hook did not block a prompt carrying a secret")
        if leaked:
            failures.append("the hook's output carried the planted token")
    probes.append(_run([sh, "-c", PROBE], env, project))
    seconds = round(time.monotonic() - started, 2)
    if probes[-1].returncode == 0 or probes[-1].stdout.strip():
        raise ev.ProtocolViolation("a Python became reachable during the Python-free run")
    if not failures and seconds > limit:
        failures.append(f"{seconds} s from nothing to a block, over the {limit:g} s limit")
    run = {
        "seconds": seconds,
        "python_probe": "found none, before and after (command -v python3, python, python3.12, uv)",
        "path_hides": hidden,
        "environment": sorted(env),
        "install_sh": "release copy pinned to this release's SHA256SUMS; --offline --skip-attestation",
        "host": "claude-code",
        "blocked": blocked,
    }
    return run, failures


def main(argv: list[str] | None = None, runner: Callable[[ev.Step], int] = ev.run_step) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=ev.EVIDENCE_DIR / f"{DIMENSION}.json",
        help="evidence JSON (default gates/evidence/install.json), written only from a complete run",
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--uv", default=os.environ.get("UV") or shutil.which("uv") or "uv")
    parser.add_argument("--work", type=Path, help="where to make the run's directory (default: temp)")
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
        version = (root / "VERSION").read_text(encoding="utf-8").strip()
        work = ev.work_dir(args.work, "gt-install-")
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
        print(f"install: {error}; update scripts/evidence/install.py. No evidence written", file=sys.stderr)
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
