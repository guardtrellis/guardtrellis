"""install/install.sh, run for real against fake releases on disk (WS1.5)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import gt_targets
import pytest
from _release import (
    CONFIG,
    INSTALL,
    ON_WINDOWS,
    build_release,
    fake_binary_script,
    host_target,
    read_receipt,
)
from _sandbox import FAKE_CURL, Sandbox, tool_or_skip, write_executable

pytestmark = pytest.mark.skipif(ON_WINDOWS, reason="install.sh is for macOS and Linux")

SCRIPT = INSTALL / "install.sh"
VERSION = "0.3.0"
ATT = CONFIG.section("attestation")
POSIX_TARGETS = [name for name, t in CONFIG.targets.items() if not t.is_windows]
UNAME_CASES = [
    (pair.split("/")[0], pair.split("/")[1], name)
    for name in POSIX_TARGETS
    for pair in CONFIG.target(name).raw["uname"]
]


def _shells() -> list[list[str]]:
    shells = [["/bin/sh"]]
    for candidate, args in (("dash", []), ("bash", ["--posix"]), ("yash", []), ("posh", [])):
        found = shutil.which(candidate)
        if found:
            shells.append([found, *args])
    return shells


SHELLS = _shells()


def run(
    box: Sandbox,
    *args: str,
    shell: list[str] | None = None,
    script: Path = SCRIPT,
    **env: str,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*(shell or ["/bin/sh"]), str(script), *args],
        env=box.environ(**env),
        capture_output=True,
        text=True,
        timeout=120,
        cwd=box.root,
    )


@pytest.fixture
def linux_box(sandbox: Sandbox) -> Sandbox:
    sandbox.fake_uname("Linux", "x86_64")
    return sandbox


@pytest.fixture
def release(tmp_path: Path):  # type: ignore[no-untyped-def]
    return build_release(tmp_path / "release", VERSION)


def prefix_of(box: Sandbox) -> Path:
    return box.root / "prefix"


def assert_nothing_installed(box: Sandbox) -> None:
    prefix = prefix_of(box)
    assert not (prefix / "bin" / "guardtrellis").exists()
    assert not (prefix / "versions" / VERSION).exists()
    leftovers = (
        list((prefix / "versions").glob(".staging*")) if (prefix / "versions").exists() else []
    )
    assert leftovers == []
    assert list(box.tmp.iterdir()) == [], "the temporary work directory must be removed"


def assert_installed(box: Sandbox, result: subprocess.CompletedProcess[str], target: str) -> dict:
    assert result.returncode == 0, result.stderr
    prefix = prefix_of(box).resolve()
    stable = prefix / "bin" / "guardtrellis"
    assert result.stdout == f"{stable}\n", (
        "stdout must hold only the absolute path for hook configs"
    )
    assert os.path.isabs(result.stdout.strip())
    assert stable.is_symlink()
    assert os.readlink(stable) == f"../versions/{VERSION}/guardtrellis"
    installed = prefix / "versions" / VERSION
    assert stable.resolve() == (installed / "guardtrellis").resolve()
    assert (installed / "_internal" / "base_library.zip").is_file()
    ran = subprocess.run(
        [str(stable), "version", "--json"], capture_output=True, text=True, check=True
    )
    assert f'"version": "{VERSION}"' in ran.stdout
    receipt = read_receipt(installed)
    assert receipt["version"] == VERSION
    assert receipt["target"] == target
    assert receipt["tool"] == "install.sh"
    assert receipt["stable_path"] == str(stable)
    assert receipt["binary_sha256"] == gt_targets.sha256_file(installed / "guardtrellis")
    assert list(box.tmp.iterdir()) == []
    return receipt


# --- static checks -----------------------------------------------------------------------


def test_shellcheck_clean() -> None:
    shellcheck = tool_or_skip("shellcheck", "pip install shellcheck-py")
    result = subprocess.run(
        [shellcheck, "--shell=sh", "--severity=style", str(SCRIPT)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("shell", SHELLS, ids=lambda s: Path(s[0]).name)
def test_parses_in_every_posix_shell(shell: list[str]) -> None:
    subprocess.run([*shell, "-n", str(SCRIPT)], check=True)


def test_never_pipes_a_download_into_a_shell_or_evals() -> None:
    code = [line for line in SCRIPT.read_text().splitlines() if not line.lstrip().startswith("#")]
    for line in code:
        assert not re.search(r"\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh)\b", line), line
        assert not re.search(r"\beval\b", line), line
        assert not re.search(r"(^|[;&|]\s*)(source|\.)\s+\S", line), line


def test_source_copy_pins_nothing() -> None:
    text = SCRIPT.read_text()
    assert "GT_VERSION='' # @rendered version" in text
    assert "GT_SHA256SUMS_SHA256='' # @rendered sha256sums" in text


def test_a_fake_tool_never_writes_through_a_linked_tool(sandbox: Sandbox, tmp_path: Path) -> None:
    """The cause of a real incident: a fake written over a link to a system tool."""
    real = tmp_path / "real-tool"
    real.write_text("#!/bin/sh\necho real\n")
    real.chmod(0o644)
    (sandbox.bin / "tool").symlink_to(real)
    with pytest.raises(RuntimeError, match="already in the sandbox"):
        sandbox.fake("tool", "#!/bin/sh\necho fake\n")
    with pytest.raises(FileExistsError):
        write_executable(sandbox.bin / "tool", "#!/bin/sh\necho fake\n")
    assert real.read_text() == "#!/bin/sh\necho real\n"
    assert oct(real.stat().st_mode & 0o777) == "0o644"
    assert (sandbox.bin / "tool").is_symlink()


# --- offline installs that succeed -------------------------------------------------------


@pytest.mark.parametrize("shell", SHELLS, ids=lambda s: Path(s[0]).name)
def test_offline_install_on_this_machine(
    sandbox: Sandbox, tmp_path: Path, shell: list[str]
) -> None:
    """The done-when check: a real offline install on the machine running the tests."""
    target = host_target()
    if target is None or CONFIG.target(target).is_windows:
        pytest.skip("this machine has no POSIX release target")
    sandbox.link("uname", required=True)
    if target.startswith("darwin-"):
        sandbox.link("sysctl", required=True)
    release = build_release(tmp_path / "release", VERSION, [target])
    result = run(
        sandbox,
        "--version", VERSION,
        "--offline", str(release.directory),
        "--prefix", str(prefix_of(sandbox)),
        "--skip-attestation",
        shell=shell,
    )  # fmt: skip
    receipt = assert_installed(sandbox, result, target)
    assert receipt["attestation"] == {"state": "skipped", "method": "none"}
    assert receipt["source"] == "offline"
    assert receipt["archive_sha256"] == gt_targets.sha256_file(release.archive(target))


@pytest.mark.parametrize(("system", "machine", "target"), UNAME_CASES)
def test_detects_each_platform(
    sandbox: Sandbox, release, system: str, machine: str, target: str
) -> None:  # type: ignore[no-untyped-def]
    sandbox.fake_uname(system, machine)
    result = run(
        sandbox, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(sandbox)), "--skip-attestation",
    )  # fmt: skip
    assert_installed(sandbox, result, target)


def test_rosetta_shell_installs_the_native_arm64_build(sandbox: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    sandbox.fake_uname("Darwin", "x86_64")
    sandbox.fake("sysctl", "#!/bin/sh\necho 1\n")
    result = run(
        sandbox, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(sandbox)), "--skip-attestation",
    )  # fmt: skip
    assert_installed(sandbox, result, "darwin-arm64")


def test_default_prefix_is_under_xdg_data_home(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory), "--skip-attestation"
    )
    assert result.returncode == 0, result.stderr
    expected = (
        (linux_box.home / ".local" / "share" / "guardtrellis").resolve() / "bin" / "guardtrellis"
    )
    assert result.stdout.strip() == str(expected)
    xdg = linux_box.root / "xdg"
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory), "--skip-attestation",
        XDG_DATA_HOME=str(xdg),
    )  # fmt: skip
    assert result.stdout.strip() == str((xdg / "guardtrellis").resolve() / "bin" / "guardtrellis")


def test_skip_attestation_warns_loudly(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 0
    warnings = [line for line in result.stderr.splitlines() if line.startswith("WARNING")]
    assert len(warnings) >= 4
    assert any("NOT checked" in line for line in warnings)
    assert "NOT verified" in result.stderr


def test_upgrade_keeps_the_hook_path_stable(linux_box: Sandbox, tmp_path: Path) -> None:
    first = build_release(tmp_path / "r1", VERSION, ["linux-x64"])
    second = build_release(tmp_path / "r2", "0.3.1", ["linux-x64"])
    args = ["--prefix", str(prefix_of(linux_box)), "--skip-attestation"]
    one = run(linux_box, "--version", VERSION, "--offline", str(first.directory), *args)
    two = run(linux_box, "--version", "0.3.1", "--offline", str(second.directory), *args)
    assert one.returncode == two.returncode == 0, one.stderr + two.stderr
    assert one.stdout == two.stdout
    stable = Path(two.stdout.strip())
    assert os.readlink(stable) == "../versions/0.3.1/guardtrellis"
    assert (prefix_of(linux_box) / "versions" / VERSION / "guardtrellis").exists()
    again = run(linux_box, "--version", "0.3.1", "--offline", str(second.directory), *args)
    assert again.returncode == 0, again.stderr
    assert sorted(p.name for p in (prefix_of(linux_box) / "versions").iterdir()) == [
        VERSION,
        "0.3.1",
    ]


# --- refusals ----------------------------------------------------------------------------


def test_refuses_a_tampered_archive(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    archive = release.archive("linux-x64")
    data = bytearray(archive.read_bytes())
    data[len(data) // 2] ^= 0xFF
    archive.write_bytes(bytes(data))
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert "checksum mismatch" in result.stderr
    assert result.stdout == ""
    assert_nothing_installed(linux_box)


def test_refuses_an_archive_swapped_for_another_valid_one(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    shutil.copyfile(release.archive("linux-arm64"), release.archive("linux-x64"))
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert "checksum mismatch" in result.stderr
    assert_nothing_installed(linux_box)


def test_refuses_when_the_checksum_is_missing(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    sums = release.current_sums()
    del sums[release.archive("linux-x64").name]
    release.rewrite_sums(sums)
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert "has no checksum for guardtrellis-0.3.0-linux-x64.tar.gz" in result.stderr
    assert_nothing_installed(linux_box)


def test_refuses_when_sha256sums_is_missing(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    release.sums.unlink()
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert "has no SHA256SUMS" in result.stderr
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda text: text + "not a checksum line\n", "malformed"),
        (lambda text: text.replace("  ", " ", 1).replace(" ", "\t", 1), "malformed"),
        (
            lambda text: text + "00" * 32 + "  guardtrellis-0.3.0-linux-x64.tar.gz\n",
            "twice with different",
        ),
    ],
    ids=["junk-line", "bad-separator", "conflicting-duplicate"],
)
def test_refuses_a_malformed_sha256sums(linux_box: Sandbox, release, mutate, message: str) -> None:  # type: ignore[no-untyped-def]
    release.rewrite_sums(raw=mutate(release.sums.read_text()))
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert message in result.stderr
    assert_nothing_installed(linux_box)


def test_accepts_binary_mode_and_upper_case_checksums(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    lines = [f"{h.upper()} *{n}\n" for n, h in release.current_sums().items()]
    release.rewrite_sums(raw="".join(lines))
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert_installed(linux_box, result, "linux-x64")


@pytest.mark.parametrize(
    ("system", "machine"),
    [
        ("FreeBSD", "amd64"),
        ("Linux", "riscv64"),
        ("Linux", "i686"),
        ("Darwin", "ppc"),
        ("SunOS", "i86pc"),
    ],
)
def test_refuses_an_unknown_platform(sandbox: Sandbox, release, system: str, machine: str) -> None:  # type: ignore[no-untyped-def]
    sandbox.fake_uname(system, machine)
    result = run(
        sandbox, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(sandbox)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert f"unsupported platform: {system} {machine}" in result.stderr
    assert_nothing_installed(sandbox)


def test_points_windows_shells_to_install_ps1(sandbox: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    sandbox.fake_uname("MINGW64_NT-10.0-22631", "x86_64")
    result = run(sandbox, "--version", VERSION, "--offline", str(release.directory))
    assert result.returncode == 1
    assert "install.ps1" in result.stderr


def test_refuses_musl_linux(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
        FAKE_LDD_OUTPUT="musl libc (x86_64)",
    )  # fmt: skip
    assert result.returncode == 1
    assert "musl" in result.stderr
    assert_nothing_installed(linux_box)


def test_refuses_without_gh_or_cosign_unless_skipped(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)),
    )  # fmt: skip
    assert result.returncode == 1
    assert "neither gh nor cosign" in result.stderr
    assert "--skip-attestation" in result.stderr
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize(
    ("reported", "exit_code", "message"),
    [("0.2.9", 0, "does not report version 0.3.0"), (VERSION, 1, "does not run on this machine")],
)
def test_refuses_a_binary_that_does_not_run_or_has_the_wrong_version(
    linux_box: Sandbox, tmp_path: Path, reported: str, exit_code: int, message: str
) -> None:
    binary = fake_binary_script(VERSION, exit_code=exit_code, reported=reported)
    release = build_release(tmp_path / "r", VERSION, ["linux-x64"], binary={"linux-x64": binary})
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert message in result.stderr
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"omit_executable": True}, "has no guardtrellis-0.3.0-linux-x64/guardtrellis"),
        ({"extra_top_level": {"evil.sh": b"echo hi\n"}}, "unexpected top-level entry: evil.sh"),
    ],
)
def test_refuses_an_archive_with_the_wrong_layout(
    linux_box: Sandbox, tmp_path: Path, kwargs: dict, message: str
) -> None:
    release = build_release(tmp_path / "r", VERSION, ["linux-x64"], **kwargs)
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert message in result.stderr
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize(
    "args",
    [
        ["--version", "../../etc"],
        ["--version", "1.2"],
        ["--version", "1.2.3;id"],
        ["--version", "1.2.3\n4.5.6"],
        ["--bogus"],
        ["--offline"],
        [],
    ],
    ids=[
        "traversal",
        "two-part",
        "injection",
        "newline",
        "unknown-option",
        "missing-value",
        "unpinned",
    ],
)
def test_usage_errors_exit_2(linux_box: Sandbox, args: list[str]) -> None:
    result = run(linux_box, *args)
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""


def test_help(linux_box: Sandbox) -> None:
    result = run(linux_box, "--help")
    assert result.returncode == 0
    assert "--offline DIR" in result.stderr
    assert "--skip-attestation" in result.stderr


# --- attestation ---------------------------------------------------------------------------


def test_offline_gh_verification_uses_the_bundle_and_trusted_root(
    linux_box: Sandbox, release
) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    release.add_trusted_root()
    linux_box.fake("gh")
    linux_box.fake("cosign")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)),
    )  # fmt: skip
    receipt = assert_installed(linux_box, result, "linux-x64")
    assert receipt["attestation"] == {"state": "verified", "method": "gh"}
    (call,) = linux_box.calls("gh")
    assert call[:3] == ["attestation", "verify", call[2]]
    assert call[2].endswith("/guardtrellis-0.3.0-linux-x64.tar.gz")
    pairs = dict(zip(call[3::2], call[4::2], strict=True))
    assert pairs["--repo"] == ATT["repo"]
    assert pairs["--signer-workflow"] == ATT["signer_workflow"]
    assert pairs["--bundle"].endswith("guardtrellis-0.3.0-linux-x64.tar.gz.intoto.jsonl")
    assert pairs["--custom-trusted-root"].endswith("trusted_root.jsonl")
    assert linux_box.calls("cosign") == []


def test_gh_failure_refuses(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    linux_box.fake("gh")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), FAKE_GH_EXIT="1",
    )  # fmt: skip
    assert result.returncode == 1
    assert "gh attestation verify failed" in result.stderr
    assert_nothing_installed(linux_box)


def test_offline_falls_back_to_cosign_when_gh_has_no_bundle(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64", attestation=False)
    release.add_trusted_root()
    linux_box.fake("gh")
    linux_box.fake("cosign")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)),
    )  # fmt: skip
    receipt = assert_installed(linux_box, result, "linux-x64")
    assert receipt["attestation"] == {"state": "verified", "method": "cosign"}
    assert linux_box.calls("gh") == []
    (call,) = linux_box.calls("cosign")
    assert call[0] == "verify-blob"
    assert call[1].endswith("/guardtrellis-0.3.0-linux-x64.tar.gz")
    assert "--offline=true" in call
    flags = {
        call[i]: call[i + 1]
        for i in range(2, len(call) - 1)
        if call[i].startswith("--") and "=" not in call[i]
    }
    assert flags["--bundle"].endswith(".tar.gz.sigstore.json")
    assert flags["--certificate-identity-regexp"] == ATT["certificate_identity_regexp"]
    assert flags["--certificate-oidc-issuer"] == ATT["oidc_issuer"]
    assert flags["--trusted-root"].endswith("trusted_root.jsonl")


def test_cosign_failure_refuses(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64", attestation=False)
    linux_box.fake("cosign")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), FAKE_COSIGN_EXIT="1",
    )  # fmt: skip
    assert result.returncode == 1
    assert "cosign verify-blob failed" in result.stderr
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize("tool", ["gh", "cosign"])
def test_offline_refuses_when_the_bundle_is_missing(linux_box: Sandbox, release, tool: str) -> None:  # type: ignore[no-untyped-def]
    linux_box.fake(tool)
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)),
    )  # fmt: skip
    assert result.returncode == 1
    assert "cannot verify the attestation" in result.stderr
    assert linux_box.calls(tool) == []
    assert_nothing_installed(linux_box)


# --- downloads -----------------------------------------------------------------------------


def test_download_fetches_over_https_from_the_release(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    linux_box.fake("curl", FAKE_CURL)
    linux_box.fake("gh")
    result = run(
        linux_box, "--version", VERSION, "--prefix", str(prefix_of(linux_box)),
        FAKE_CURL_ROOT=str(release.directory),
    )  # fmt: skip
    receipt = assert_installed(linux_box, result, "linux-x64")
    assert receipt["source"] == "download"
    base = CONFIG.download_base(VERSION)
    urls = [call[-1] for call in linux_box.calls("curl")]
    assert urls == [
        f"{base}/SHA256SUMS",
        f"{base}/guardtrellis-0.3.0-linux-x64.tar.gz",
        f"{base}/guardtrellis-0.3.0-linux-x64.tar.gz.intoto.jsonl",
    ]
    for call in linux_box.calls("curl"):
        assert call[:2] == ["--proto", "=https"]
        assert "--fail" in call
    (gh_call,) = linux_box.calls("gh")
    assert "--bundle" in gh_call


def test_download_refuses_a_plain_http_mirror(linux_box: Sandbox) -> None:
    linux_box.fake("curl")
    result = run(
        linux_box, "--version", VERSION, "--prefix", str(prefix_of(linux_box)),
        "--base-url", "http://mirror.example/gt",
    )  # fmt: skip
    assert result.returncode == 1
    assert "non-https" in result.stderr
    assert linux_box.calls("curl") == []


# --- a copy rendered for a release ------------------------------------------------------------


def _render(tmp_path: Path, release) -> Path:  # type: ignore[no-untyped-def]
    import render

    out = tmp_path / "rendered"
    render.render_install_scripts(VERSION, release.sums, out)
    return out / "install.sh"


def test_rendered_copy_installs_its_pinned_version(
    linux_box: Sandbox, release, tmp_path: Path
) -> None:  # type: ignore[no-untyped-def]
    script = _render(tmp_path, release)
    result = run(
        linux_box, "--offline", str(release.directory), "--prefix", str(prefix_of(linux_box)),
        "--skip-attestation", script=script,
    )  # fmt: skip
    receipt = assert_installed(linux_box, result, "linux-x64")
    assert receipt["sha256sums_pinned"] is True
    assert "matches the hash pinned in this script" in result.stderr


def test_rendered_copy_refuses_a_consistent_but_swapped_release(
    linux_box: Sandbox, release, tmp_path: Path
) -> None:  # type: ignore[no-untyped-def]
    script = _render(tmp_path, release)
    # An attacker who controls the download location rebuilds archive and SHA256SUMS together.
    backdoored = {"linux-x64": fake_binary_script(VERSION) + "# backdoor\n"}
    forged = build_release(tmp_path / "forged", VERSION, binary=backdoored)
    result = run(
        linux_box, "--offline", str(forged.directory), "--prefix", str(prefix_of(linux_box)),
        "--skip-attestation", script=script,
    )  # fmt: skip
    assert result.returncode == 1
    assert "does not match the hash pinned" in result.stderr
    assert_nothing_installed(linux_box)


def test_rendered_copy_with_another_version_says_nothing_is_pinned(
    linux_box: Sandbox, release, tmp_path: Path
) -> None:  # type: ignore[no-untyped-def]
    script = _render(tmp_path, release)
    other = build_release(tmp_path / "other", "0.3.1", ["linux-x64"])
    result = run(
        linux_box, "--version", "0.3.1", "--offline", str(other.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation", script=script,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert "no SHA256SUMS hash is pinned for 0.3.1" in result.stderr
