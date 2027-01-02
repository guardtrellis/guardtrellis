"""guardtrellis.delivery: the running binary's path, hash and attestation status (WS1.5)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import guardtrellis
from guardtrellis import delivery

REPO = Path(__file__).resolve().parents[2]
TARGETS_TOML = REPO / "packaging" / "targets.toml"


class FakeRun:
    """Stands in for subprocess.run: records the command and answers as told."""

    def __init__(
        self, returncode: int = 0, stderr: str = "", raises: BaseException | None = None
    ) -> None:
        self.returncode = returncode
        self.stderr = stderr
        self.raises = raises
        self.calls: list[list[str]] = []
        self.kwargs: list[dict[str, Any]] = []

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(command)
        self.kwargs.append(kwargs)
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(command, self.returncode, "", self.stderr)


# An absolute folder on this platform: on Windows a lookup result needs a drive (or a UNC
# share), so "/opt/tools" there is relative to the current drive and never run.
TOOLS = Path(os.path.abspath(os.sep)) / "opt" / "tools"


def which_of(*present: str) -> Any:
    return lambda name: str(TOOLS / name) if name in present else None


@pytest.fixture
def binary(tmp_path: Path) -> Path:
    folder = tmp_path / "versions" / "0.3.0"
    folder.mkdir(parents=True)
    exe = folder / "guardtrellis"
    exe.write_bytes(b"\x7fELF pretend binary")
    return exe


def write_receipt(binary: Path, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema": 1,
        "tool": "install.sh",
        "version": "0.3.0",
        "target": "linux-x64",
        "archive": "guardtrellis-0.3.0-linux-x64.tar.gz",
        "archive_sha256": "ab" * 32,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "sha256sums_pinned": True,
        "attestation": {"state": "verified", "method": "gh"},
        "source": "download",
        "stable_path": "/home/u/.local/share/guardtrellis/bin/guardtrellis",
        "installed_at": "2026-12-02T20:30:00Z",
    }
    data.update(overrides)
    (binary.parent / delivery.RECEIPT_NAME).write_text(json.dumps(data))
    return data


# --- what is reported without a check ------------------------------------------------------------


def test_reports_path_hash_and_version_of_a_frozen_binary(binary: Path) -> None:
    run = FakeRun()
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of("gh"), run=run)
    assert info.frozen is True
    assert info.path == binary.resolve()
    assert info.sha256 == hashlib.sha256(binary.read_bytes()).hexdigest()
    assert info.version == guardtrellis.__version__
    assert info.problem is None
    assert info.attestation.state == "unknown"
    assert info.attestation.checked is False
    assert delivery.VERIFY_FLAG in info.attestation.reason
    assert run.calls == [], "the attestation is checked only when asked"


def test_defaults_to_sys_executable_when_frozen(
    binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(binary))
    info = delivery.binary_info(which=which_of(), run=FakeRun())
    assert info.frozen is True
    assert info.path == binary.resolve()


def test_a_windows_console_script_is_found_without_its_exe_suffix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The console-script launcher drops ".exe" from argv[0] (…\\Scripts\\guardtrellis),
    and Python 3.11's shutil.which adds no suffix to a path with a folder in it (3.12+
    tries PATHEXT), so on 3.11 doctor could not tell which file was running."""
    launcher = tmp_path / "Scripts" / "guardtrellis.exe"
    launcher.parent.mkdir()
    launcher.write_bytes(b"MZ pretend launcher")
    argv0 = str(launcher.with_suffix(""))
    monkeypatch.setattr(delivery, "sys", SimpleNamespace(platform="win32", argv=[argv0]))

    def which_311(cmd: str, mode: int = os.F_OK | os.X_OK, path: str | None = None) -> str | None:
        assert os.path.dirname(cmd)  # with a folder: the name itself, no PATHEXT
        return cmd if os.path.isfile(cmd) else None

    monkeypatch.setattr(delivery, "shutil", SimpleNamespace(which=which_311))
    info = delivery.binary_info(frozen=False, which=which_of(), run=FakeRun())
    assert info.path == launcher.resolve()
    assert info.problem is None


def test_follows_the_stable_symlink_to_the_real_binary(binary: Path, tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("symlinks need extra rights on Windows")
    link = tmp_path / "bin" / "guardtrellis"
    link.parent.mkdir()
    link.symlink_to(binary)
    write_receipt(binary)
    info = delivery.binary_info(executable=link, frozen=True, which=which_of(), run=FakeRun())
    assert info.path == binary.resolve()
    assert info.receipt is not None


def test_python_install_is_not_a_release_binary(binary: Path) -> None:
    run = FakeRun()
    info = delivery.binary_info(
        executable=binary, frozen=False, verify_attestation=True, which=which_of("gh"), run=run
    )
    assert info.frozen is False
    assert info.receipt is None
    assert info.attestation.state == "unknown"
    assert "Python installation" in info.attestation.reason
    assert run.calls == []
    checks = {c.name: c for c in delivery.doctor_checks(info)}
    assert checks["binary"].ok and "Python install" in checks["binary"].message
    assert checks["attestation"].ok


def test_receipt_verified_and_unchanged_is_still_not_verified(binary: Path) -> None:
    write_receipt(binary)
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of(), run=FakeRun())
    assert info.receipt is not None and info.receipt.attestation_method == "gh"
    assert info.attestation.state == "unknown"
    assert "verified it with gh at install (2026-12-02T20:30:00Z)" in info.attestation.reason
    assert "unchanged" in info.attestation.reason


def test_receipt_from_a_skipped_check_is_unverified(binary: Path) -> None:
    write_receipt(binary, attestation={"state": "skipped", "method": "none"})
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of(), run=FakeRun())
    assert info.attestation.state == "unverified"
    assert "without checking the attestation (skipped)" in info.attestation.reason
    checks = {c.name: c for c in delivery.doctor_checks(info)}
    assert checks["attestation"].ok is False
    assert checks["attestation"].fix


def test_receipt_from_an_editor_package_is_unknown_not_a_warning(binary: Path) -> None:
    # guardtrellis self-install: the VS Code extension placed the binary it carries, after
    # checking its SHA-256; no release attestation was checked, and none was skipped.
    write_receipt(
        binary,
        tool="guardtrellis self-install",
        attestation={"state": "editor-package", "method": "sha256"},
    )
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of(), run=FakeRun())
    assert info.attestation.state == "unknown"
    assert "from the editor extension that carries it" in info.attestation.reason
    assert delivery.VERIFY_FLAG in info.attestation.reason
    assert {c.name: c for c in delivery.doctor_checks(info)}["attestation"].ok


def test_an_editor_package_binary_changed_since_is_still_unverified(binary: Path) -> None:
    write_receipt(binary, attestation={"state": "editor-package", "method": "sha256"})
    binary.write_bytes(b"\x7fELF swapped binary")
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of(), run=FakeRun())
    assert info.attestation.state == "unverified"


def test_binary_changed_since_install_is_unverified(binary: Path) -> None:
    write_receipt(binary)
    binary.write_bytes(b"\x7fELF swapped binary")
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of(), run=FakeRun())
    assert info.attestation.state == "unverified"
    assert "changed since install" in info.attestation.reason
    assert not delivery.doctor_checks(info)[1].ok


@pytest.mark.parametrize(
    "content",
    [b"not json", b'{"tool": "install.sh"}', b"[]", b'{"attestation": 5}', b"x" * 70000],
    ids=["not-json", "missing-keys", "list", "wrong-type", "too-large"],
)
def test_malformed_receipt_is_a_problem_not_a_crash(binary: Path, content: bytes) -> None:
    (binary.parent / delivery.RECEIPT_NAME).write_bytes(content)
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of(), run=FakeRun())
    assert info.receipt is None
    assert info.problem is not None and delivery.RECEIPT_NAME in info.problem
    assert info.attestation.state == "unknown"
    assert delivery.doctor_checks(info)[0].ok is False


def test_unreadable_binary_is_reported(tmp_path: Path) -> None:
    missing = tmp_path / "gone" / "guardtrellis"
    info = delivery.binary_info(
        executable=missing, frozen=True, which=which_of("gh"), run=FakeRun()
    )
    assert info.sha256 is None
    assert info.problem is not None and "cannot read" in info.problem
    assert info.attestation.state == "unknown"
    checks = delivery.doctor_checks(info)
    assert checks[0].ok is False and checks[0].fix


# --- the live check ------------------------------------------------------------------------------


def test_gh_verifies_with_the_release_identity(binary: Path) -> None:
    run = FakeRun(0)
    info = delivery.binary_info(
        executable=binary,
        frozen=True,
        verify_attestation=True,
        which=which_of("gh", "cosign"),
        run=run,
    )
    assert info.attestation == delivery.Attestation("verified", "verified with gh", "gh", True)
    (command,) = run.calls
    assert command == [
        str(TOOLS / "gh"), "attestation", "verify", str(binary.resolve()),
        "--repo", delivery.REPO, "--signer-workflow", delivery.SIGNER_WORKFLOW,
        "--source-ref", f"refs/tags/v{guardtrellis.__version__}", "--deny-self-hosted-runners",
    ]  # fmt: skip
    kwargs = run.kwargs[0]
    assert kwargs["stdin"] is subprocess.DEVNULL and kwargs["timeout"] == 60.0
    assert kwargs["env"]["GH_PROMPT_DISABLED"] == "1"
    assert kwargs["env"]["NoDefaultCurrentDirectoryInExePath"] == "1"
    checks = {c.name: c for c in delivery.doctor_checks(info)}
    assert checks["attestation"].ok and checks["attestation"].message.startswith("verified")


def test_gh_uses_the_bundle_next_to_the_binary(binary: Path) -> None:
    bundle = binary.with_name(binary.name + delivery.ATTESTATION_SUFFIX)
    bundle.write_text("{}")
    run = FakeRun(0)
    delivery.verify_attestation(binary, version="0.3.0", which=which_of("gh"), run=run)
    assert run.calls[0][-2:] == ["--bundle", str(bundle)]


def test_gh_failure_is_unverified_with_its_last_line(binary: Path) -> None:
    run = FakeRun(1, stderr="Loaded digest\n\x1b[31mX\x1b[0m no matching attestations found\n")
    att = delivery.verify_attestation(binary, version="0.3.0", which=which_of("gh"), run=run)
    assert att.state == "unverified"
    assert att.checked and att.method == "gh"
    assert "exit 1" in att.reason and "no matching attestations found" in att.reason
    assert "\x1b" not in att.reason


def test_live_failure_on_a_changed_binary_says_both(binary: Path) -> None:
    write_receipt(binary)
    binary.write_bytes(b"\x7fELF swapped binary")
    info = delivery.binary_info(
        executable=binary,
        frozen=True,
        verify_attestation=True,
        which=which_of("gh"),
        run=FakeRun(1),
    )
    assert info.attestation.state == "unverified"
    assert "differs from the one recorded" in info.attestation.reason


def test_cosign_needs_its_bundle(binary: Path) -> None:
    run = FakeRun(0)
    att = delivery.verify_attestation(binary, version="9.8.7", which=which_of("cosign"), run=run)
    assert att.state == "unknown" and run.calls == []
    assert binary.name + delivery.SIGNATURE_SUFFIX in att.reason
    bundle = binary.with_name(binary.name + delivery.SIGNATURE_SUFFIX)
    bundle.write_text("{}")
    att = delivery.verify_attestation(binary, version="9.8.7", which=which_of("cosign"), run=run)
    assert att == delivery.Attestation("verified", "verified with cosign", "cosign", True)
    (command,) = run.calls
    assert command[:3] == [str(TOOLS / "cosign"), "verify-blob", str(binary)]
    flags = dict(zip(command[3::2], command[4::2], strict=True))
    assert flags == {
        "--bundle": str(bundle),
        "--certificate-identity": (
            "https://github.com/guardtrellis/guardtrellis/.github/workflows/release-platform.yml"
            "@refs/tags/v9.8.7"
        ),
        "--certificate-oidc-issuer": delivery.OIDC_ISSUER,
    }


def test_no_tool_is_unknown_and_a_failed_doctor_check(binary: Path) -> None:
    info = delivery.binary_info(
        executable=binary, frozen=True, verify_attestation=True, which=which_of(), run=FakeRun()
    )
    assert info.attestation.state == "unknown"
    assert "neither gh nor cosign" in info.attestation.reason
    check = delivery.doctor_checks(info)[1]
    assert check.ok is False, "a check that was asked for and could not run is a warning"
    assert check.fix and "(https://cli.github.com)" in check.fix.split()


@pytest.mark.parametrize(
    ("raises", "expected"),
    [
        (subprocess.TimeoutExpired(["gh"], 5), "timed out after 5s"),
        (FileNotFoundError(2, "No such file or directory"), "could not run gh"),
    ],
)
def test_tool_errors_are_unknown(binary: Path, raises: BaseException, expected: str) -> None:
    att = delivery.verify_attestation(
        binary, version="0.3.0", timeout=5, which=which_of("gh"), run=FakeRun(raises=raises)
    )
    assert att.state == "unknown" and att.checked
    assert expected in att.reason


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as the fake gh")
def test_real_subprocess_with_a_fake_gh_on_path(
    binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    log = tmp_path / "gh.log"
    gh = bindir / "gh"
    gh.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{log}"\necho "nope: tampered" >&2\nexit 1\n')
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    att = delivery.verify_attestation(binary, version="0.3.0")
    assert att.state == "unverified"
    assert att.reason == "gh could not verify it (exit 1): nope: tampered"
    assert log.read_text().splitlines()[:3] == ["attestation", "verify", str(binary)]


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as the fake gh")
def test_tool_output_is_read_as_utf8_whatever_the_locale(binary: Path, tmp_path: Path) -> None:
    """gh and cosign write UTF-8. Read in the locale's encoding (cp1252 on Windows, ASCII
    under LC_ALL=C here) their output came back garbled, or raised and took doctor down."""
    gh = tmp_path / "fakebin" / "gh"
    gh.parent.mkdir()
    gh.write_bytes(b"#!/bin/sh\nprintf '\\342\\234\\227 no match \\342\\226\\201\\n' >&2\nexit 1\n")
    gh.chmod(0o755)
    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from guardtrellis import delivery\n"
        "gh = sys.argv[2]\n"
        "att = delivery.verify_attestation(\n"
        "    Path(sys.argv[1]), version='0.3.0', which=lambda name: gh if name == 'gh' else None\n"
        ")\n"
        "print(json.dumps([att.state, att.reason]))\n"
    )
    env = {**os.environ, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    proc = subprocess.run(
        [sys.executable, "-c", script, str(binary), str(gh)],
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    reason = "gh could not verify it (exit 1): \u2717 no match \u2581"
    assert json.loads(proc.stdout) == ["unverified", reason]


def test_to_dict_is_json_ready(binary: Path) -> None:
    write_receipt(binary)
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of(), run=FakeRun())
    data = json.loads(json.dumps(info.to_dict()))
    assert data["path"] == str(binary.resolve())
    assert data["attestation"]["state"] == "unknown"
    assert data["receipt"]["tool"] == "install.sh"


# --- platform names ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("system", "machine", "target"),
    [
        ("darwin", "arm64", "darwin-arm64"),
        ("darwin", "x86_64", "darwin-x64"),
        ("linux", "x86_64", "linux-x64"),
        ("linux", "aarch64", "linux-arm64"),
        ("win32", "AMD64", "windows-x64"),
        ("win32", "ARM64", None),
        ("freebsd14", "amd64", None),
    ],
)
def test_current_target(system: str, machine: str, target: str | None) -> None:
    assert delivery.current_target(system, machine) == target


# --- agreement with packaging/targets.toml -------------------------------------------------------


@pytest.fixture
def targets_toml() -> dict[str, Any]:
    if not TARGETS_TOML.is_file():
        if os.environ.get("GT_REQUIRE_SPEC"):
            pytest.fail(f"GT_REQUIRE_SPEC is set but {TARGETS_TOML} is missing")
        pytest.skip("packaging/targets.toml is only in a platform checkout")
    with TARGETS_TOML.open("rb") as handle:
        return tomllib.load(handle)


def test_constants_match_targets_toml(targets_toml: dict[str, Any]) -> None:
    att = targets_toml["attestation"]
    assert delivery.REPO == att["repo"]
    assert delivery.SIGNER_WORKFLOW == att["signer_workflow"]
    assert delivery.OIDC_ISSUER == att["oidc_issuer"]
    assert delivery.CERTIFICATE_IDENTITY == att["certificate_identity"]
    assert delivery.SOURCE_REF == att["source_ref"]
    assert delivery.ATTESTATION_SUFFIX == att["attestation_suffix"]
    assert delivery.SIGNATURE_SUFFIX == att["signature_suffix"]
    assert delivery.RECEIPT_NAME == targets_toml["install"]["receipt"]
    assert delivery.MANIFEST_NAME == targets_toml["archive"]["manifest"]


def test_platform_table_matches_targets_toml(targets_toml: dict[str, Any]) -> None:
    systems = {"Darwin": "darwin", "Linux": "linux"}
    expected: dict[tuple[str, str], str] = {}
    for name, table in targets_toml["targets"].items():
        for pair in table.get("uname", []):
            system, machine = pair.split("/")
            expected[(systems[system], machine.lower())] = name
        for arch in table.get("windows_arch", []):
            expected[("win32", arch.lower())] = name
    assert dict(delivery.TARGETS) == expected


# --- review 1: where gh and cosign come from, and what they are bound to ---------------------

PLANTED = "#!/bin/sh\ntouch '{marker}'\nexit 0\n"


def _plant(directory: Path, marker: Path) -> None:
    for name in ("gh", "gh.exe", "gh.cmd", "gh.bat", "cosign", "cosign.exe"):
        tool = directory / name
        tool.write_text(PLANTED.format(marker=marker))
        tool.chmod(0o755)


def test_tools_are_never_found_in_the_current_directory(
    binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review 1, B2: a repository with gh.cmd or gh at its top level, doctor run inside it."""
    repo = tmp_path / "cloned-repo"
    repo.mkdir()
    marker = tmp_path / "planted-ran"
    _plant(repo, marker)
    elsewhere = tmp_path / "empty-bin"
    elsewhere.mkdir()
    monkeypatch.chdir(repo)
    path = os.pathsep.join(["", ".", "relative" + os.sep + "..", str(repo), str(elsewhere)])
    monkeypatch.setenv("PATH", path)
    assert delivery.find_tool("gh") is None
    assert delivery.find_tool("cosign") is None
    att = delivery.verify_attestation(binary, version="0.3.0")
    assert att.state == "unknown" and "neither gh nor cosign" in att.reason
    assert not marker.exists()


@pytest.mark.parametrize("found", [".\\gh.EXE", "gh", "./gh", "bin/gh"])
def test_a_relative_lookup_result_is_never_run(binary: Path, found: str) -> None:
    run = FakeRun(0)
    att = delivery.verify_attestation(binary, version="0.3.0", which=lambda name: found, run=run)
    assert att.state == "unknown"
    assert run.calls == []


@pytest.mark.parametrize(
    ("found", "trusted"),
    [
        ("/opt/tools/gh", False),  # relative to the current drive
        ("\\opt\\tools\\gh.exe", False),
        ("C:gh.exe", False),  # relative to drive C's current directory
        ("C:/Program Files/GitHub CLI/gh.exe", True),
        ("c:/tools/gh.exe", True),
    ],
)
def test_on_windows_only_a_drive_or_share_path_is_run(
    monkeypatch: pytest.MonkeyPatch, found: str, trusted: bool
) -> None:
    monkeypatch.setattr(delivery, "sys", SimpleNamespace(platform="win32"))
    assert (delivery._trusted_tool(found) == found) is trusted


def test_a_lookup_result_in_the_current_directory_is_never_run(
    binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    run = FakeRun(0)
    planted = str(tmp_path / "gh")
    att = delivery.verify_attestation(binary, version="0.3.0", which=lambda name: planted, run=run)
    assert att.state == "unknown"
    assert run.calls == []


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as the tool")
def test_find_tool_returns_an_absolute_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "gh").write_text("#!/bin/sh\n")
    (bindir / "gh").chmod(0o644)
    monkeypatch.setenv("PATH", str(bindir))
    assert delivery.find_tool("gh") is None, "not executable"
    (bindir / "gh").chmod(0o755)
    assert delivery.find_tool("gh") == str(bindir / "gh")


def test_verification_is_bound_to_the_binarys_own_version(binary: Path) -> None:
    """Review 1, S1: an attestation from another branch or tag must not count."""
    run = FakeRun(0)
    delivery.binary_info(
        executable=binary, frozen=True, verify_attestation=True, which=which_of("gh"), run=run
    )
    (command,) = run.calls
    assert command[command.index("--source-ref") + 1] == f"refs/tags/v{guardtrellis.__version__}"
    assert "--deny-self-hosted-runners" in command


@pytest.mark.parametrize(
    "stderr",
    [
        "To get started with GitHub CLI, please run:  gh auth login",
        "error creating Sigstore verifier: no valid Sigstore verifiers could be initialized",
        "Get https://api.github.com/...: dial tcp: lookup api.github.com: no such host",
        "HTTP 401: Bad credentials",
    ],
)
def test_gh_that_cannot_check_is_unknown_not_unverified(binary: Path, stderr: str) -> None:
    att = delivery.verify_attestation(
        binary, version="0.3.0", which=which_of("gh"), run=FakeRun(1, stderr=stderr)
    )
    assert att.state == "unknown" and att.checked
    assert "could not check" in att.reason
    info = delivery.BinaryInfo(True, binary, "ab" * 32, "0.3.0", "linux-x64", None, att)
    check = delivery.doctor_checks(info)[1]
    assert check.ok is False and check.fix and "gh auth login" in check.fix


# --- the build manifest: every file of the one-folder build -----------------------------------


def make_build(root: Path, version: str = "0.3.0") -> Path:
    """A stand-in one-folder build, laid out as PyInstaller's noarchive build is: the
    executable, and _internal/ with the package's modules and data."""
    package = root / "_internal" / "guardtrellis"
    package.mkdir(parents=True)
    exe = root / "guardtrellis"
    exe.write_bytes(b"\x7fELF pretend bootloader")
    (package / "engine.pyc").write_bytes(b"pretend engine")
    (package / "decision-table.json").write_text('{"policies": {}}', encoding="utf-8")
    (root / "_internal" / "libpython3.12.so.1.0").write_bytes(b"pretend libpython")
    return exe


def write_manifest(root: Path, version: str = "0.3.0") -> str:
    raw = delivery.build_manifest(root, version=version, target="linux-x64")
    (root / delivery.MANIFEST_NAME).write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def test_the_manifest_lists_every_file_sorted_with_its_digest(tmp_path: Path) -> None:
    root = tmp_path / "guardtrellis"
    make_build(root)
    if sys.platform != "win32":
        os.symlink("libpython3.12.so.1.0", root / "_internal" / "libpython3.12.so")
    raw = delivery.build_manifest(root, version="0.3.0", target="linux-x64")
    assert raw == delivery.build_manifest(root, version="0.3.0", target="linux-x64")
    data = json.loads(raw)
    assert data["schema"] == 1 and data["version"] == "0.3.0" and data["target"] == "linux-x64"
    paths = [item["path"] for item in data["files"]]
    assert (
        paths
        == sorted(paths)
        == [
            "_internal/guardtrellis/decision-table.json",
            "_internal/guardtrellis/engine.pyc",
            "_internal/libpython3.12.so.1.0",
            "guardtrellis",
        ]
    )
    table = root / "_internal" / "guardtrellis" / "decision-table.json"
    assert data["files"][0]["sha256"] == hashlib.sha256(table.read_bytes()).hexdigest()
    if sys.platform != "win32":
        assert data["links"] == [
            {"path": "_internal/libpython3.12.so", "target": "libpython3.12.so.1.0"}
        ]


def test_an_intact_build_verifies_against_its_manifest_digest(tmp_path: Path) -> None:
    root = tmp_path / "guardtrellis"
    make_build(root)
    digest = write_manifest(root)
    manifest = delivery.verify_build(root, digest)
    assert manifest.digest == digest and manifest.version == "0.3.0"
    assert (
        manifest.files["guardtrellis"]
        == hashlib.sha256((root / "guardtrellis").read_bytes()).hexdigest()
    )
    # What an install adds next to the executable afterwards is not part of the build.
    (root / delivery.RECEIPT_NAME).write_text("{}")
    (root / ("guardtrellis" + delivery.ATTESTATION_SUFFIX)).write_text("{}")
    (root / (delivery.MANIFEST_NAME + delivery.SIGNATURE_SUFFIX)).write_text("{}")
    delivery.verify_build(root, digest)


@pytest.mark.parametrize(
    "change",
    ["decision table", "module", "executable", "missing", "added", "added inside", "link"],
)
def test_any_change_to_the_build_is_refused(tmp_path: Path, change: str) -> None:
    root = tmp_path / "guardtrellis"
    make_build(root)
    if change == "link" and sys.platform == "win32":
        pytest.skip("symbolic links")
    if change == "link":
        os.symlink("libpython3.12.so.1.0", root / "_internal" / "libpython3.12.so")
    digest = write_manifest(root)
    internal = root / "_internal"
    if change == "decision table":
        (internal / "guardtrellis" / "decision-table.json").write_text('{"policies": {"x": 1}}')
    elif change == "module":
        (internal / "guardtrellis" / "engine.pyc").write_bytes(b"other engine")
    elif change == "executable":
        (root / "guardtrellis").write_bytes(b"\x7fELF other bootloader")
    elif change == "missing":
        (internal / "guardtrellis" / "engine.pyc").unlink()
    elif change == "added":
        (root / "sitecustomize.py").write_text("")
    elif change == "added inside":
        (internal / "guardtrellis" / "extra.pyc").write_bytes(b"")
    else:
        (internal / "libpython3.12.so").unlink()
        os.symlink("../guardtrellis", internal / "libpython3.12.so")
    with pytest.raises(delivery.ManifestError) as refused:
        delivery.verify_build(root, digest)
    assert "guardtrellis-manifest.json" in str(refused.value)


def test_a_manifest_that_is_not_the_expected_one_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "guardtrellis"
    make_build(root)
    digest = write_manifest(root)
    # A manifest rewritten to match a changed tree no longer has the shipped digest.
    (root / "_internal" / "guardtrellis" / "decision-table.json").write_text("{}")
    write_manifest(root)
    with pytest.raises(delivery.ManifestError):
        delivery.verify_build(root, digest)
    with pytest.raises(delivery.ManifestError):
        delivery.verify_build(root, "not hex")


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b'{"schema": 2, "version": "0.3.0", "target": null, "files": [], "links": []}',
        b'{"schema": 1, "version": "0.3.0", "target": null, "files": [{"path": "/etc/x", '
        b'"sha256": "' + b"a" * 64 + b'"}], "links": []}',
        b'{"schema": 1, "version": "0.3.0", "target": null, "files": [{"path": "../x", '
        b'"sha256": "' + b"a" * 64 + b'"}], "links": []}',
        b'{"schema": 1, "version": "0.3.0", "target": null, "files": [{"path": "a", '
        b'"sha256": "xyz"}], "links": []}',
        b'{"schema": 1, "version": "0.3.0", "target": null, "files": [{"path": "a", '
        b'"sha256": "' + b"a" * 64 + b'"}, {"path": "a", "sha256": "' + b"b" * 64 + b'"}], '
        b'"links": []}',
    ],
)
def test_a_malformed_manifest_is_refused(tmp_path: Path, body: bytes) -> None:
    root = tmp_path / "guardtrellis"
    make_build(root)
    (root / delivery.MANIFEST_NAME).write_bytes(body)
    with pytest.raises(delivery.ManifestError):
        delivery.verify_build(root, hashlib.sha256(body).hexdigest())


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links")
def test_a_manifest_that_is_a_link_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "guardtrellis"
    make_build(root)
    raw = delivery.build_manifest(root, version="0.3.0", target="linux-x64")
    (tmp_path / "elsewhere.json").write_bytes(raw)
    os.symlink(tmp_path / "elsewhere.json", root / delivery.MANIFEST_NAME)
    with pytest.raises(delivery.ManifestError):
        delivery.verify_build(root, hashlib.sha256(raw).hexdigest())


def test_doctor_checks_every_file_of_a_frozen_build(tmp_path: Path) -> None:
    root = tmp_path / "versions" / "0.3.0.abcdef"
    exe = make_build(root)
    digest = write_manifest(root)
    write_receipt(exe, manifest_sha256=digest)
    info = delivery.binary_info(executable=exe, frozen=True, which=which_of())
    assert info.manifest_sha256 == digest and info.problem is None
    files = {check.name: check for check in delivery.doctor_checks(info)}["files"]
    assert files.ok and digest in files.message
    # A changed decision table after install: doctor fails the files line.
    (root / "_internal" / "guardtrellis" / "decision-table.json").write_text("{}")
    info = delivery.binary_info(executable=exe, frozen=True, which=which_of())
    files = {check.name: check for check in delivery.doctor_checks(info)}["files"]
    assert not files.ok and "decision-table.json" in files.message and files.fix


def test_doctor_fails_a_frozen_build_without_a_manifest(binary: Path) -> None:
    info = delivery.binary_info(executable=binary, frozen=True, which=which_of())
    files = {check.name: check for check in delivery.doctor_checks(info)}["files"]
    assert not files.ok and delivery.MANIFEST_NAME in files.message


def test_a_python_install_has_no_files_line(binary: Path) -> None:
    info = delivery.binary_info(executable=binary, frozen=False, which=which_of())
    assert "files" not in {check.name for check in delivery.doctor_checks(info)}


def test_a_manifest_replaced_since_install_is_unverified(tmp_path: Path) -> None:
    root = tmp_path / "versions" / "0.3.0.abcdef"
    exe = make_build(root)
    write_manifest(root)
    write_receipt(exe, manifest_sha256="ab" * 32)
    info = delivery.binary_info(executable=exe, frozen=True, which=which_of())
    assert info.attestation.state == "unverified"
    assert delivery.MANIFEST_NAME in info.attestation.reason


def test_the_live_check_attests_the_manifest_when_the_build_has_one(tmp_path: Path) -> None:
    root = tmp_path / "versions" / "0.3.0.abcdef"
    exe = make_build(root)
    write_manifest(root)
    run = FakeRun()
    delivery.binary_info(
        executable=exe, frozen=True, verify_attestation=True, which=which_of("gh"), run=run
    )
    assert run.calls[0][3] == str((root / delivery.MANIFEST_NAME).resolve())
