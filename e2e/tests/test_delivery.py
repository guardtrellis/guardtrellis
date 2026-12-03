"""Delivery (WS1.5): ``install/install.sh --offline`` with a fake release directory installs
a binary that then answers a hook; a tampered archive is refused.

The fake release holds a real archive in the documented layout
(``guardtrellis-<version>-<target>/guardtrellis``) whose executable is a two-line shim
that runs the binary under test, so the installed copy reports the right version and can
answer hooks. Attestation is skipped with a pinned SHA-256 (``--skip-attestation
--archive-sha256``), as the installer allows offline. Point ``GT_E2E_INSTALL_SH`` at an
install.sh to test one outside this checkout (for example the WS1.5 worktree's).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shlex
import sys
import tarfile
from pathlib import Path

import pytest

from harness import REPO_ROOT, leaks, payloads
from harness.binary import spawn
from hosts import emulator, write_reference_config

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="install.sh is the macOS and Linux installer")
TARGETS = {
    ("Linux", "x86_64"): "linux-x64",
    ("Linux", "aarch64"): "linux-arm64",
    ("Darwin", "arm64"): "darwin-arm64",
    ("Darwin", "x86_64"): "darwin-x64",
}


def _install_sh() -> Path:
    path = Path(os.environ.get("GT_E2E_INSTALL_SH") or REPO_ROOT / "install" / "install.sh")
    if not path.is_file():
        pytest.fail(f"the installer is missing: {path} (WS1.5 ships install/install.sh)", pytrace=False)
    return path


def _target() -> str:
    found = TARGETS.get((platform.system(), platform.machine()))
    if found is None:
        pytest.skip("no release target for this machine")
    return found


def _release(sandbox, binary, version: str, target: str) -> tuple[Path, str]:
    directory = sandbox.root / "release"
    sandbox.safe_mkdir(directory)
    root = f"guardtrellis-{version}-{target}"
    shim = f'#!/bin/sh\nexec {shlex.join(binary.argv)} "$@"\n'.encode()
    archive = directory / f"{root}.tar.gz"
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as tar:  # fs-ok: an in-memory archive
        folder = tarfile.TarInfo(root)
        folder.type, folder.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(folder)
        member = tarfile.TarInfo(f"{root}/guardtrellis")
        member.size, member.mode = len(shim), 0o755
        tar.addfile(member, io.BytesIO(shim))
    sandbox.write(archive, packed.getvalue())
    digest = hashlib.sha256(packed.getvalue()).hexdigest()
    sandbox.write(directory / "SHA256SUMS", f"{digest}  {archive.name}\n")
    return directory, digest


def _run_installer(sandbox, script: Path, release: Path, version: str, digest: str):
    prefix = sandbox.xdg("data") / "guardtrellis"
    argv = ["sh", str(script), "--offline", str(release), "--version", version, "--prefix", str(prefix)]
    argv += ["--skip-attestation", "--archive-sha256", digest]
    return spawn(argv, env=sandbox.env(), cwd=sandbox.root, timeout=300, confine_to=sandbox.root), prefix


@pytest.fixture
def release(binary, sandbox, need):
    need("version")
    script = _install_sh()
    from harness import confine

    confine.trust(script)  # the checkout's installer, run confined
    version = str(binary.version_info["version"])
    directory, digest = _release(sandbox, binary, version, _target())
    return script, directory, version, digest


def test_offline_install_then_a_hook_through_the_installed_binary(release, sandbox, need, canaries, record) -> None:
    need("hook:claude-code")
    script, directory, version, digest = release
    result, prefix = _run_installer(sandbox, script, directory, version, digest)
    assert result.returncode == 0, result.err[-600:]
    stable = Path(result.text.strip())
    assert stable == prefix / "bin" / "guardtrellis" and sandbox.exists(stable)
    receipt = next((prefix / "versions").glob(f"{version}.*/install-receipt.json"))
    assert json.loads(sandbox.safe_read_text(receipt))["archive_sha256"] == digest
    command = shlex.join([str(stable), "hook", "claude-code", "--protocol", "1", "--event", "UserPromptSubmit"])
    write_reference_config("claude-code", sandbox, {"UserPromptSubmit": command}, scope="user")
    canary = canaries.make("github_classic")
    variant = payloads.variants("claude-code", "UserPromptSubmit")[0]
    egress = emulator("claude-code", sandbox).fire(payloads.build(variant, sandbox, canary.text))
    ok = egress.blocked and not leaks.search(canary, "egress", egress.model_texts() + egress.stdout_texts())
    record(
        kind="delivery",
        name="offline install, then a hook through the installed binary",
        status="pass" if ok else "fail",
    )
    assert ok


@pytest.mark.parametrize("tamper", ["archive", "pin"])
def test_a_tampered_archive_is_refused(release, sandbox, record, tamper: str) -> None:
    script, directory, version, digest = release
    if tamper == "archive":
        archive = next(directory.glob("*.tar.gz"))
        sandbox.write(archive, sandbox.safe_read_bytes(archive) + b"\0")
    else:
        digest = "0" * 64
    result, prefix = _run_installer(sandbox, script, directory, version, digest)
    refused = result.returncode == 1 and not (prefix / "bin" / "guardtrellis").exists()
    record(kind="delivery", name=f"tampered {tamper} refused", status="pass" if refused else "fail")
    assert refused, (result.returncode, result.err[-300:])


def test_skipping_attestation_needs_a_pinned_hash(release, sandbox) -> None:
    script, directory, version, _ = release
    prefix = sandbox.xdg("data") / "guardtrellis"
    argv = [
        "sh",
        str(script),
        "--offline",
        str(directory),
        "--version",
        version,
        "--prefix",
        str(prefix),
        "--skip-attestation",
    ]
    result = spawn(argv, env=sandbox.env(), cwd=sandbox.root, timeout=300, confine_to=sandbox.root)
    assert result.returncode == 1 and not (prefix / "bin" / "guardtrellis").exists()
