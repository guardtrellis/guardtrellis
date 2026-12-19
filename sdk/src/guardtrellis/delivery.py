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
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

REPO = "guardtrellis/guardtrellis"
SIGNER_WORKFLOW = "guardtrellis/guardtrellis/.github/workflows/release-platform.yml"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
# Bound to one release: the release workflow, run for the tag of the binary's own version.
CERTIFICATE_IDENTITY = "https://github.com/guardtrellis/guardtrellis/.github/workflows/release-platform.yml@refs/tags/v{version}"
SOURCE_REF = "refs/tags/v{version}"
ATTESTATION_SUFFIX = ".intoto.jsonl"
SIGNATURE_SUFFIX = ".sigstore.json"
RECEIPT_NAME = "install-receipt.json"
# Written by the build next to the executable: every file of the one-folder build with its
# SHA-256. Its own SHA-256 is what SHA256SUMS, the release attestation and the editor
# extension name, so one digest covers the code that decides, not just the bootloader.
MANIFEST_NAME = "guardtrellis-manifest.json"
MANIFEST_SCHEMA = 1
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
# Output from gh or cosign meaning "could not check" (login, network, trust root fetch), not
# "checked and it does not match".
_CANNOT_CHECK = (
    "gh auth login",
    "authentication",
    "bad credentials",
    "http 401",
    "http 403",
    "rate limit",
    "no valid sigstore verifiers",
    "tuf",
    "dial tcp",
    "no such host",
    "could not resolve",
    "connection refused",
    "network is unreachable",
    "tls handshake",
    "i/o timeout",
)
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
    # The build manifest's SHA-256, when the installer recorded it.
    manifest_sha256: str | None = None
    source: str | None = None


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
    # The build manifest's SHA-256 (frozen builds), and why the build's files do not match
    # it, or None when every file does.
    manifest_sha256: str | None = None
    files_problem: str | None = None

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


# --- the build manifest ------------------------------------------------------------------

_MANIFEST_MAX_BYTES = 16 * 1024 * 1024
_HEX64 = re.compile(r"[0-9a-f]{64}")
_PROBLEMS_SHOWN = 3


class ManifestError(ValueError):
    """A build whose files do not match its manifest, or a manifest that cannot be used.
    The message names the manifest and at most a few relative paths, never contents."""


@dataclass(frozen=True)
class Manifest:
    """A build manifest: relative POSIX path to SHA-256 for every file, and the text of
    every symbolic link, as the build wrote them; ``digest`` is the manifest file's own
    SHA-256."""

    version: str
    target: str | None
    files: Mapping[str, str]
    links: Mapping[str, str]
    digest: str


def _walk_build(root: Path, skip: frozenset[str]) -> tuple[dict[str, str], dict[str, str]]:
    """Every regular file (with its SHA-256) and link (with its text) under ``root``,
    without following links. Names in ``skip`` are left out at the top level only."""
    files: dict[str, str] = {}
    links: dict[str, str] = {}
    for directory, dirs, names in os.walk(root):
        base = Path(directory)
        for name in [*dirs, *names]:
            path = base / name
            relative = path.relative_to(root).as_posix()
            if base == root and name in skip:
                continue
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                links[relative] = os.readlink(path)
            elif getattr(info, "st_file_attributes", 0) & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0
            ):
                raise ManifestError(f"{relative} is a junction or reparse point")
            elif stat.S_ISREG(info.st_mode):
                files[relative] = sha256_file(path)
            elif not stat.S_ISDIR(info.st_mode):
                raise ManifestError(f"{relative} is not a file, directory or link")
    return files, links


def build_manifest(root: Path, *, version: str, target: str | None) -> bytes:
    """The manifest of the one-folder build at ``root``, as bytes to write to
    ``root/MANIFEST_NAME``: every file's relative path and SHA-256 and every link's text,
    sorted by path. The same tree always gives the same bytes."""
    if os.path.lexists(root / RECEIPT_NAME):
        raise ManifestError(f"{root} holds {RECEIPT_NAME}: an installed copy, not a build")
    files, links = _walk_build(root, frozenset({MANIFEST_NAME}))
    body = {
        "schema": MANIFEST_SCHEMA,
        "version": version,
        "target": target,
        "files": [{"path": path, "sha256": files[path]} for path in sorted(files)],
        "links": [{"path": path, "target": links[path]} for path in sorted(links)],
    }
    return (json.dumps(body, indent=1) + "\n").encode("ascii")


def _relative(path: object) -> str:
    if (
        not isinstance(path, str)
        or not path
        or path.startswith("/")
        or "\\" in path
        or ":" in path
        or any(part in ("", ".", "..") for part in path.split("/"))
    ):
        raise ManifestError(f"{MANIFEST_NAME} lists a path outside the build")
    return path


def read_manifest(root: Path) -> Manifest:
    """Parse ``root/MANIFEST_NAME``, which must be a regular file (never a link)."""
    path = root / MANIFEST_NAME
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise ManifestError(f"the build has no {MANIFEST_NAME}") from None
    except OSError as error:
        raise ManifestError(f"cannot read {MANIFEST_NAME}: {error.strerror}") from None
    if not stat.S_ISREG(info.st_mode):
        raise ManifestError(f"{MANIFEST_NAME} is not a regular file")
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MANIFEST_MAX_BYTES + 1)
    except OSError as error:
        raise ManifestError(f"cannot read {MANIFEST_NAME}: {error.strerror}") from None
    if len(raw) > _MANIFEST_MAX_BYTES:
        raise ManifestError(f"{MANIFEST_NAME} is too large")
    try:
        data = json.loads(raw.decode("utf-8"))
        if data["schema"] != MANIFEST_SCHEMA:
            raise ManifestError(f"{MANIFEST_NAME} has an unknown schema")
        version, target = data["version"], data["target"]
        if not isinstance(version, str) or not (target is None or isinstance(target, str)):
            raise ManifestError(f"{MANIFEST_NAME} is malformed")
        files: dict[str, str] = {}
        links: dict[str, str] = {}
        for item in data["files"]:
            name, digest = _relative(item["path"]), item["sha256"]
            if not isinstance(digest, str) or not _HEX64.fullmatch(digest) or name in files:
                raise ManifestError(f"{MANIFEST_NAME} is malformed")
            files[name] = digest
        for item in data["links"]:
            name, text = _relative(item["path"]), item["target"]
            if not isinstance(text, str) or name in links or name in files:
                raise ManifestError(f"{MANIFEST_NAME} is malformed")
            links[name] = text
    except ManifestError:
        raise
    except (ValueError, KeyError, TypeError):
        raise ManifestError(f"{MANIFEST_NAME} is malformed") from None
    digest = hashlib.sha256(raw).hexdigest()
    return Manifest(version, target, MappingProxyType(files), MappingProxyType(links), digest)


def _added_after_build(root: Path, manifest: Manifest) -> frozenset[str]:
    """Top-level names an install or release may add next to the build: the receipt, and
    attestation bundles of the manifest and of the build's top-level files."""
    covered = [MANIFEST_NAME, *(name for name in manifest.files if "/" not in name)]
    bundles = {
        f"{name}{suffix}" for name in covered for suffix in (ATTESTATION_SUFFIX, SIGNATURE_SUFFIX)
    }
    return frozenset({MANIFEST_NAME, RECEIPT_NAME, *bundles})


def verify_build(root: Path, expected_digest: str | None) -> Manifest:
    """Check every file and link under ``root`` against its manifest, and the manifest
    against ``expected_digest`` (None: the manifest is taken as it is, for a record of
    what changed). ManifestError names what differs."""
    if expected_digest is not None and not _HEX64.fullmatch(expected_digest):
        raise ManifestError(f"the expected {MANIFEST_NAME} digest is not 64 hex digits")
    manifest = read_manifest(root)
    if expected_digest is not None and manifest.digest != expected_digest:
        raise ManifestError(f"{MANIFEST_NAME} is not the one this build was made with")
    skip = _added_after_build(root, manifest)
    for name in (MANIFEST_NAME, RECEIPT_NAME):
        if os.path.islink(root / name):
            raise ManifestError(f"{name} is a link")
    try:
        files, links = _walk_build(root, skip)
    except OSError as error:
        raise ManifestError(f"cannot read the build: {error.strerror}") from None
    changed = sorted(
        name for name in files.keys() & manifest.files if files[name] != manifest.files[name]
    )
    missing = sorted(manifest.files.keys() - files.keys())
    added = sorted(files.keys() - manifest.files.keys())
    relinked = sorted(
        name
        for name in links.keys() | manifest.links.keys()
        if links.get(name) != manifest.links.get(name)
    )
    problems = [
        (what, names)
        for what, names in (
            ("changed", changed),
            ("missing", missing),
            ("not in it", added),
            ("links differ", relinked),
        )
        if names
    ]
    if problems:
        parts = []
        for what, names in problems:
            shown = ", ".join(names[:_PROBLEMS_SHOWN])
            more = (
                f" and {len(names) - _PROBLEMS_SHOWN} more" if len(names) > _PROBLEMS_SHOWN else ""
            )
            parts.append(f"{what}: {shown}{more}")
        raise ManifestError(f"the build does not match {MANIFEST_NAME} ({'; '.join(parts)})")
    return manifest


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
            manifest_sha256=(
                None
                if data.get("manifest_sha256") is None
                else str(data["manifest_sha256"]).lower()
            ),
            source=None if data.get("source") is None else str(data["source"]),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, f"{RECEIPT_NAME} is malformed"
    return receipt, None


def _absolute(path: str) -> bool:
    if sys.platform == "win32":
        # Not "\\foo" or "C:foo": those are relative to the current drive or directory.
        return bool(re.match(r"^([A-Za-z]:[\\/]|\\\\)", path))
    return path.startswith("/")


def _same_place(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def clean_path(path: str | None = None) -> list[str]:
    """PATH without empty, "." or other relative entries, or the current directory itself."""
    raw = os.environ.get("PATH", "") if path is None else path
    here = os.getcwd()
    return [d for d in raw.split(os.pathsep) if d and _absolute(d) and not _same_place(d, here)]


def find_tool(name: str) -> str | None:
    """The absolute path of executable `name`, never from the current directory.

    ``shutil.which`` is not used: on Windows it searches the current directory first, even
    with an explicit path, so a repository holding gh.cmd or gh.exe would be run. Only
    ``name.exe`` counts on Windows; a planted .cmd or .bat never does.
    """
    filename = f"{name}.exe" if sys.platform == "win32" else name
    for directory in clean_path():
        candidate = os.path.join(directory, filename)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _trusted_tool(found: str | None) -> str | None:
    """A lookup result we will run: absolute and not in the current directory."""
    if not found or not _absolute(found):
        return None
    if _same_place(os.path.dirname(found), os.getcwd()):
        return None
    return found


def _run_tool(method: str, command: Sequence[str], timeout: float, run: Runner) -> Attestation:
    # NoDefaultCurrentDirectoryInExePath: Windows must not search the current directory for
    # anything the tool itself starts.
    env = dict(
        os.environ, GH_PROMPT_DISABLED="1", NO_COLOR="1", NoDefaultCurrentDirectoryInExePath="1"
    )
    try:
        # gh and cosign write UTF-8 whatever the locale (cp1252 on Windows would garble it,
        # or raise and take doctor down); only a reason string is made from it.
        result = run(
            list(command),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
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
    output = f"{result.stderr or ''}\n{result.stdout or ''}"
    detail = _clean(result.stderr or "") or _clean(result.stdout or "")
    if any(marker in output.lower() for marker in _CANNOT_CHECK):
        reason = f"{method} could not check it (exit {result.returncode})"
        return Attestation("unknown", f"{reason}: {detail}" if detail else reason, method, True)
    reason = f"{method} could not verify it (exit {result.returncode})"
    if detail:
        reason = f"{reason}: {detail}"
    return Attestation("unverified", reason, method, True)


def verify_attestation(
    path: Path,
    *,
    version: str,
    timeout: float = _DEFAULT_TIMEOUT,
    which: Which = find_tool,
    run: Runner = subprocess.run,
) -> Attestation:
    """Check the Sigstore attestation of the file at ``path`` now, for release ``version``.

    Uses ``gh attestation verify`` (with the bundle next to the file when there is one, else
    GitHub's attestation API), or ``cosign verify-blob`` with the signature bundle next to the
    file, both bound to the release workflow run for tag ``v<version>`` on a GitHub-hosted
    runner, with the tools' own trust root. Tools are run only by absolute path, never from
    the current directory. A tool that runs and does not confirm gives ``unverified``; no
    tool, a missing bundle, a timeout, a tool that cannot start, or one that could not check
    (not logged in, no network) gives ``unknown``.
    """
    gh = _trusted_tool(which("gh"))
    cosign = _trusted_tool(which("cosign"))
    gh_bundle = path.with_name(path.name + ATTESTATION_SUFFIX)
    cosign_bundle = path.with_name(path.name + SIGNATURE_SUFFIX)
    if gh:
        command = [
            gh, "attestation", "verify", str(path),
            "--repo", REPO, "--signer-workflow", SIGNER_WORKFLOW,
            "--source-ref", SOURCE_REF.format(version=version), "--deny-self-hosted-runners",
        ]  # fmt: skip
        if gh_bundle.is_file():
            command += ["--bundle", str(gh_bundle)]
        return _run_tool("gh", command, timeout, run)
    if cosign and cosign_bundle.is_file():
        command = [
            cosign, "verify-blob", str(path),
            "--bundle", str(cosign_bundle),
            "--certificate-identity", CERTIFICATE_IDENTITY.format(version=version),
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
    if not candidate.is_file() and sys.platform == "win32":
        # A console-script launcher (guardtrellis.exe) drops ".exe" from argv[0], and
        # Python 3.11's shutil.which adds no suffix to a path with a folder in it.
        candidate = Path(argv0 + ".exe")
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
    which: Which = find_tool,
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
    manifest_sha256: str | None = None
    files_problem: str | None = None
    if is_frozen and path is not None:
        receipt, receipt_problem = read_receipt(path.parent)
        problem = problem or receipt_problem
        try:
            manifest_sha256 = read_manifest(path.parent).digest
            verify_build(path.parent, manifest_sha256)
        except ManifestError as error:
            files_problem = str(error)

    attestation = _attestation(
        is_frozen,
        path,
        sha256,
        receipt,
        verify_attestation,
        timeout,
        which,
        run,
        __version__,
        manifest_sha256,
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
        manifest_sha256=manifest_sha256,
        files_problem=files_problem,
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
    version: str,
    manifest_sha256: str | None = None,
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
    manifest_changed = (
        receipt is not None
        and receipt.manifest_sha256 is not None
        and receipt.manifest_sha256 != manifest_sha256
    )
    if verify:
        # The manifest names every file of the build, so attesting it covers them all (with
        # the files line, which checks them against it); the executable alone does not.
        subject = path.parent / MANIFEST_NAME if manifest_sha256 is not None else path
        live = verify_attestation(subject, version=version, timeout=timeout, which=which, run=run)
        if changed or manifest_changed:
            note = f"; the build differs from the one recorded in {RECEIPT_NAME} at install"
            return Attestation(live.state, live.reason + note, live.method, live.checked)
        return live
    if changed:
        return Attestation(
            "unverified",
            f"the binary changed since install: its SHA-256 differs from {RECEIPT_NAME}",
        )
    if manifest_changed:
        return Attestation(
            "unverified",
            f"the build changed since install: its {MANIFEST_NAME} differs from the one "
            f"recorded in {RECEIPT_NAME}",
        )
    if receipt is not None and receipt.attestation_state == "editor-package":
        # guardtrellis self-install: an editor extension placed the build it carries, after
        # checking every file against the manifest it was built with.
        return Attestation(
            "unknown",
            f"placed by {receipt.tool} from the editor extension that carries it, which "
            f"checked every file against its {MANIFEST_NAME} ({receipt.installed_at}); not "
            f"checked against the release attestation; run doctor {VERIFY_FLAG} to check it now",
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
        fix = (
            "install gh (https://cli.github.com) or cosign, log in with gh auth login and check "
            f"the network, then run doctor {VERIFY_FLAG}"
        )
    checks.append(DoctorCheck("attestation", not failed, f"{att.state}: {att.reason}", fix))
    if info.frozen:
        if info.files_problem is None and info.manifest_sha256 is not None:
            checks.append(
                DoctorCheck(
                    "files",
                    True,
                    f"every file of the build matches {MANIFEST_NAME} "
                    f"(sha256 {info.manifest_sha256})",
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    "files",
                    False,
                    info.files_problem or f"the build has no {MANIFEST_NAME}",
                    "reinstall GuardTrellis with install.sh, install.ps1, your package manager "
                    "or the editor extension; a build whose files changed must not run hooks",
                )
            )
    return checks
