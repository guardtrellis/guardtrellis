"""Where the running ``guardtrellis`` binary came from (WS1.5, for WS1.3's ``doctor``).

:func:`binary_info` reports the running binary's path, SHA-256, version and Sigstore
attestation status (``verified``, ``unverified`` or ``unknown``, always with a reason).
:func:`doctor_checks` turns that into ``doctor`` lines, each with a fix.

The attestation is checked only when asked (``verify_attestation=True``), because the check
may need the network and the ``gh`` or ``cosign`` tool. Without it the status comes from what
can be known locally: whether this is a release binary at all, and what the install script
recorded in ``install-receipt.json`` next to the binary. A receipt is a record, not proof,
so it never makes the status ``verified``; it can make it ``unverified`` (installed without
the check, or the binary changed since).

Standard library only, imported lazily by the CLI. The names below mirror
packaging/targets.toml; sdk/tests/test_delivery.py keeps them equal.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

REPO = "guardtrellis/guardtrellis"
SIGNER_WORKFLOW = "guardtrellis/guardtrellis/.github/workflows/release.yml"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
CERTIFICATE_IDENTITY_REGEXP = (
    r"^https://github\.com/guardtrellis/guardtrellis/\.github/workflows/release\.yml@refs/tags/v"
)
ATTESTATION_SUFFIX = ".intoto.jsonl"
SIGNATURE_SUFFIX = ".sigstore.json"
RECEIPT_NAME = "install-receipt.json"
# The doctor flag that asks for the live check; named in reasons so users know what to run.
VERIFY_FLAG = "--verify-attestation"

# (sys.platform, platform.machine().lower()) -> release target in packaging/targets.toml.
TARGETS: Mapping[tuple[str, str], str] = {
    ("darwin", "arm64"): "darwin-arm64",
    ("darwin", "x86_64"): "darwin-x64",
    ("linux", "x86_64"): "linux-x64",
    ("linux", "amd64"): "linux-x64",
    ("linux", "aarch64"): "linux-arm64",
    ("linux", "arm64"): "linux-arm64",
    ("win32", "amd64"): "windows-x64",
    ("win32", "x64"): "windows-x64",
}

AttestationState = Literal["verified", "unverified", "unknown"]
Which = Callable[[str], str | None]
Runner = Callable[..., "subprocess.CompletedProcess[str]"]

_RECEIPT_MAX_BYTES = 64 * 1024
_REASON_MAX_CHARS = 300
_DEFAULT_TIMEOUT = 60.0


@dataclass(frozen=True)
class Attestation:
    """The attestation status of one binary, with the reason for it."""

    state: AttestationState
    reason: str
    # "gh" or "cosign" when a tool ran; None otherwise.
    method: str | None = None
    # True when a live check was attempted now (even if no tool could run it).
    checked: bool = False


@dataclass(frozen=True)
class Receipt:
    """What an install script recorded next to the binary (install-receipt.json)."""

    tool: str
    version: str
    target: str
    binary_sha256: str
    attestation_state: str
    attestation_method: str
    installed_at: str
    stable_path: str | None


@dataclass(frozen=True)
class BinaryInfo:
    """Path, hash, version and attestation of the running ``guardtrellis``."""

    frozen: bool
    path: Path | None
    sha256: str | None
    version: str
    target: str | None
    receipt: Receipt | None
    attestation: Attestation
    # Set when the binary or its receipt could not be read; never holds file contents.
    problem: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["path"] = None if self.path is None else str(self.path)
        return data


@dataclass(frozen=True)
class DoctorCheck:
    """One ``doctor`` line: a check name, whether it passed, what was found, and a fix."""

    name: str
    ok: bool
    message: str
    fix: str | None = None


def current_target(system: str | None = None, machine: str | None = None) -> str | None:
    """The release target for this machine, or None for a platform with no release build."""
    system = sys.platform if system is None else system
    machine = (platform.machine() if machine is None else machine).lower()
    return TARGETS.get((system, machine))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _clean(text: str) -> str:
    """One short printable line from tool output, for a reason string."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    line = lines[-1] if lines else ""
    line = "".join(ch if ch.isprintable() else "?" for ch in line)
    if len(line) > _REASON_MAX_CHARS:
        line = line[: _REASON_MAX_CHARS - 3] + "..."
    return line


def read_receipt(directory: Path) -> tuple[Receipt | None, str | None]:
    """Parse install-receipt.json in ``directory``. Returns (receipt, problem)."""
    path = directory / RECEIPT_NAME
    try:
        with path.open("rb") as handle:
            raw = handle.read(_RECEIPT_MAX_BYTES + 1)
    except FileNotFoundError:
        return None, None
    except OSError as error:
        return None, f"cannot read {RECEIPT_NAME}: {error.strerror or type(error).__name__}"
    if len(raw) > _RECEIPT_MAX_BYTES:
        return None, f"{RECEIPT_NAME} is too large to be a receipt"
    try:
        data = json.loads(raw.decode("utf-8"))
        attestation = data["attestation"]
        receipt = Receipt(
            tool=str(data["tool"]),
            version=str(data["version"]),
            target=str(data["target"]),
            binary_sha256=str(data["binary_sha256"]).lower(),
            attestation_state=str(attestation["state"]),
            attestation_method=str(attestation["method"]),
            installed_at=str(data["installed_at"]),
            stable_path=None if data.get("stable_path") is None else str(data["stable_path"]),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, f"{RECEIPT_NAME} is malformed"
    return receipt, None


def _run_tool(method: str, command: Sequence[str], timeout: float, run: Runner) -> Attestation:
    env = dict(os.environ, GH_PROMPT_DISABLED="1", NO_COLOR="1")
    try:
        result = run(
            list(command),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Attestation("unknown", f"{method} timed out after {timeout:g}s", method, True)
    except OSError as error:
        why = error.strerror or type(error).__name__
        return Attestation("unknown", f"could not run {method}: {why}", method, True)
    if result.returncode == 0:
        return Attestation("verified", f"verified with {method}", method, True)
    detail = _clean(result.stderr or "") or _clean(result.stdout or "")
    reason = f"{method} could not verify it (exit {result.returncode})"
    if detail:
        reason = f"{reason}: {detail}"
    return Attestation("unverified", reason, method, True)


def verify_attestation(
    path: Path,
    *,
    timeout: float = _DEFAULT_TIMEOUT,
    which: Which = shutil.which,
    run: Runner = subprocess.run,
) -> Attestation:
    """Check the Sigstore attestation of the file at ``path`` now.

    Uses ``gh attestation verify`` (with the bundle next to the file when there is one, else
    GitHub's attestation API), or ``cosign verify-blob`` with the signature bundle next to the
    file. A tool that runs and does not confirm gives ``unverified``; no tool, a missing
    bundle, a timeout or a tool that cannot start gives ``unknown``.
    """
    gh = which("gh")
    cosign = which("cosign")
    gh_bundle = path.with_name(path.name + ATTESTATION_SUFFIX)
    cosign_bundle = path.with_name(path.name + SIGNATURE_SUFFIX)
    if gh:
        command = [
            gh, "attestation", "verify", str(path),
            "--repo", REPO, "--signer-workflow", SIGNER_WORKFLOW,
        ]  # fmt: skip
        if gh_bundle.is_file():
            command += ["--bundle", str(gh_bundle)]
        return _run_tool("gh", command, timeout, run)
    if cosign and cosign_bundle.is_file():
        command = [
            cosign, "verify-blob", str(path),
            "--bundle", str(cosign_bundle),
            "--certificate-identity-regexp", CERTIFICATE_IDENTITY_REGEXP,
            "--certificate-oidc-issuer", OIDC_ISSUER,
        ]  # fmt: skip
        return _run_tool("cosign", command, timeout, run)
    if cosign:
        return Attestation(
            "unknown",
            f"cosign needs {cosign_bundle.name} next to the binary and it is missing; "
            "install gh to check with GitHub's attestation API",
            checked=True,
        )
    return Attestation(
        "unknown", "neither gh nor cosign is installed, so it cannot be checked", checked=True
    )


def _entry_path() -> Path | None:
    argv0 = sys.argv[0] if sys.argv else ""
    if not argv0:
        return None
    candidate = Path(argv0)
    if not candidate.is_file():
        found = shutil.which(argv0)
        if found is None:
            return None
        candidate = Path(found)
    return candidate.resolve()


def binary_info(
    *,
    verify_attestation: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
    executable: Path | None = None,
    frozen: bool | None = None,
    which: Which = shutil.which,
    run: Runner = subprocess.run,
) -> BinaryInfo:
    """Describe the running binary. Never raises for a missing or unreadable file.

    ``executable`` and ``frozen`` default to the running process (``sys.executable`` and
    PyInstaller's ``sys.frozen``); tests pass them explicitly.
    """
    from . import __version__

    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    if executable is not None:
        path: Path | None = Path(executable).resolve()
    elif is_frozen:
        path = Path(sys.executable).resolve()
    else:
        path = _entry_path()
    target = current_target()

    sha256: str | None = None
    problem: str | None = None
    if path is None:
        problem = "cannot tell which file is running"
    else:
        try:
            sha256 = sha256_file(path)
        except OSError as error:
            problem = f"cannot read {path}: {error.strerror or type(error).__name__}"

    receipt: Receipt | None = None
    if is_frozen and path is not None:
        receipt, receipt_problem = read_receipt(path.parent)
        problem = problem or receipt_problem

    attestation = _attestation(
        is_frozen, path, sha256, receipt, verify_attestation, timeout, which, run
    )
    return BinaryInfo(
        frozen=is_frozen,
        path=path,
        sha256=sha256,
        version=__version__,
        target=target,
        receipt=receipt,
        attestation=attestation,
        problem=problem,
    )


def _attestation(
    is_frozen: bool,
    path: Path | None,
    sha256: str | None,
    receipt: Receipt | None,
    verify: bool,
    timeout: float,
    which: Which,
    run: Runner,
) -> Attestation:
    if not is_frozen:
        return Attestation(
            "unknown",
            "not a release binary: running from a Python installation, where pip checks the "
            "wheel's hash; release attestations cover the standalone binaries",
        )
    if path is None or sha256 is None:
        return Attestation("unknown", "the binary could not be read, so it cannot be checked")
    changed = receipt is not None and receipt.binary_sha256 != sha256
    if verify:
        live = verify_attestation(path, timeout=timeout, which=which, run=run)
        if changed:
            note = f"; the binary differs from the one recorded in {RECEIPT_NAME} at install"
            return Attestation(live.state, live.reason + note, live.method, live.checked)
        return live
    if changed:
        return Attestation(
            "unverified",
            f"the binary changed since install: its SHA-256 differs from {RECEIPT_NAME}",
        )
    if receipt is not None and receipt.attestation_state != "verified":
        return Attestation(
            "unverified",
            f"installed by {receipt.tool} without checking the attestation "
            f"({receipt.attestation_state}); run doctor {VERIFY_FLAG} to check it now",
        )
    if receipt is not None:
        return Attestation(
            "unknown",
            f"not checked now; {receipt.tool} verified it with {receipt.attestation_method} at "
            f"install ({receipt.installed_at}) and the binary is unchanged since; run doctor "
            f"{VERIFY_FLAG} to check it now",
        )
    return Attestation("unknown", f"not checked; run doctor {VERIFY_FLAG} to check it now")


def doctor_checks(info: BinaryInfo) -> list[DoctorCheck]:
    """The ``binary`` and ``attestation`` lines for ``guardtrellis doctor``.

    A check fails (doctor warns and exits 1) when the binary cannot be read, when the
    attestation is ``unverified``, or when a check that was asked for could not run.
    """
    checks: list[DoctorCheck] = []
    where = "release binary" if info.frozen else "Python install"
    if info.path is not None and info.sha256 is not None and info.problem is None:
        checks.append(
            DoctorCheck(
                "binary",
                True,
                f"{info.path} ({where}, {info.version}, {info.target or 'unlisted platform'}, "
                f"sha256 {info.sha256})",
            )
        )
    else:
        checks.append(
            DoctorCheck(
                "binary",
                False,
                f"{info.path or 'unknown path'} ({where}): {info.problem}",
                "reinstall GuardTrellis with install.sh, install.ps1 or your package manager",
            )
        )
    att = info.attestation
    failed = att.state == "unverified" or (att.checked and att.state == "unknown")
    fix: str | None = None
    if att.state == "unverified":
        fix = (
            "reinstall from the GitHub release with install.sh or install.ps1, which verify "
            f"the attestation, then run doctor {VERIFY_FLAG}"
        )
    elif failed:
        fix = f"install gh (https://cli.github.com) or cosign, then run doctor {VERIFY_FLAG}"
    checks.append(DoctorCheck("attestation", not failed, f"{att.state}: {att.reason}", fix))
    return checks
