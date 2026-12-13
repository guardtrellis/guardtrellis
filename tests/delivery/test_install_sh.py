"""install/install.sh, run for real against fake releases on disk (WS1.5)."""

from __future__ import annotations

import io
import os
import re
import shutil
import stat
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
    is_copy_of,
    read_receipt,
    target_for_uname,
)
from _sandbox import FAKE_CURL, SYSTEM_DIRS, Sandbox, tool_or_skip, write_executable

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


def _out_of_band_pin(box: Sandbox, args: tuple[str, ...]) -> list[str]:
    """What a user does to use --skip-attestation: pass the archive's SHA-256 from elsewhere."""
    if "--skip-attestation" not in args or "--archive-sha256" in args or "--offline" not in args:
        return []
    offline = Path(args[args.index("--offline") + 1])
    version = args[args.index("--version") + 1] if "--version" in args else VERSION
    if "FAKE_UNAME_S" in box.env:
        target = target_for_uname(box.env["FAKE_UNAME_S"], box.env["FAKE_UNAME_M"])
    else:
        target = host_target()
    if target is None:
        return []
    archive = offline / CONFIG.archive_name(version, target)
    return ["--archive-sha256", gt_targets.sha256_file(archive)] if archive.is_file() else []


def run(
    box: Sandbox,
    *args: str,
    shell: list[str] | None = None,
    script: Path = SCRIPT,
    pin: bool = True,
    timeout: int = 120,
    **env: str,
) -> subprocess.CompletedProcess[str]:
    extra = _out_of_band_pin(box, args) if pin else []
    return subprocess.run(
        [*(shell or ["/bin/sh"]), str(script), *args, *extra],
        env=box.environ(**env),
        capture_output=True,
        text=True,
        timeout=timeout,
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
    if (prefix / "versions").exists():
        assert sorted(p.name for p in (prefix / "versions").iterdir()) == []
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
    link = os.readlink(stable)
    assert link.startswith("../versions/") and link.endswith("/guardtrellis"), link
    installed = prefix / "versions" / link.split("/")[2]
    assert is_copy_of(installed.name, VERSION), installed.name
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
    assert receipt["manifest_sha256"] == gt_targets.sha256_file(
        installed / "guardtrellis-manifest.json"
    )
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
    arm64 = gt_targets.sha256_file(release.archive("darwin-arm64"))
    result = run(
        sandbox, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(sandbox)), "--skip-attestation", "--archive-sha256", arm64,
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
    versions = prefix_of(linux_box) / "versions"
    (first_copy,) = (p.name for p in versions.iterdir() if p.name.startswith(f"{VERSION}."))
    second_copy = os.readlink(stable).split("/")[2]
    assert is_copy_of(second_copy, "0.3.1") and (versions / first_copy / "guardtrellis").exists()
    again = run(linux_box, "--version", "0.3.1", "--offline", str(second.directory), *args)
    assert again.returncode == 0, again.stderr
    third_copy = os.readlink(stable).split("/")[2]
    assert third_copy != second_copy, "a reinstall gets a fresh copy, so the link never dangles"
    assert sorted(p.name for p in versions.iterdir()) == sorted([first_copy, third_copy])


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

IDENTITY = f"https://github.com/guardtrellis/guardtrellis/.github/workflows/release-platform.yml@refs/tags/v{VERSION}"


def flag_pairs(call: list[str], start: int) -> dict[str, str]:
    pairs: dict[str, str] = {}
    i = start
    while i < len(call):
        if "=" in call[i] or i + 1 == len(call) or call[i + 1].startswith("--"):
            pairs[call[i]] = ""
            i += 1
        else:
            pairs[call[i]] = call[i + 1]
            i += 2
    return pairs


@pytest.fixture
def trust_root(tmp_path: Path) -> Path:
    """A trusted root the user chose, kept apart from the artifacts."""
    path = tmp_path / "chosen" / "trusted_root.jsonl"
    path.parent.mkdir()
    path.write_text('{"chosen": "by the user"}\n')
    return path


def test_offline_gh_verification_binds_to_the_release(
    linux_box: Sandbox, release, trust_root: Path
) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    linux_box.fake("gh")
    linux_box.fake("cosign")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--trusted-root", str(trust_root),
    )  # fmt: skip
    receipt = assert_installed(linux_box, result, "linux-x64")
    assert receipt["attestation"] == {"state": "verified", "method": "gh"}
    (call,) = linux_box.calls("gh")
    assert call[:2] == ["attestation", "verify"]
    assert call[2].endswith("/guardtrellis-0.3.0-linux-x64.tar.gz")
    pairs = flag_pairs(call, 3)
    assert pairs["--repo"] == ATT["repo"]
    assert pairs["--signer-workflow"] == ATT["signer_workflow"]
    assert pairs["--source-ref"] == f"refs/tags/v{VERSION}"
    assert "--deny-self-hosted-runners" in pairs
    assert pairs["--bundle"].endswith("guardtrellis-0.3.0-linux-x64.tar.gz.intoto.jsonl")
    assert Path(pairs["--custom-trusted-root"]).name == "trusted_root.jsonl"
    assert linux_box.calls("cosign") == []


@pytest.mark.parametrize("tool", ["gh", "cosign"])
def test_a_trust_root_planted_with_the_artifacts_is_never_used(
    linux_box: Sandbox, release, tool: str
) -> None:  # type: ignore[no-untyped-def]
    """Review 1, B1: whoever writes the offline directory must not pick the trust anchors."""
    release.add_sidecars("linux-x64")
    release.add_trusted_root()
    linux_box.fake(tool)
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)),
    )  # fmt: skip
    assert result.returncode == 1
    assert "needs a trusted root" in result.stderr
    assert linux_box.calls(tool) == [], "the verifier must not even run against it"
    assert_nothing_installed(linux_box)


def test_a_pinned_trust_root_is_taken_from_the_artifacts_only_if_it_matches(
    linux_box: Sandbox, release, tmp_path: Path
) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    good = release.add_trusted_root()
    script = _render(tmp_path, release, trusted_root=good)
    linux_box.fake("gh")
    ok = run(linux_box, "--offline", str(release.directory), "--prefix", str(prefix_of(linux_box)),
             script=script)  # fmt: skip
    assert_installed(linux_box, ok, "linux-x64")
    (call,) = linux_box.calls("gh")
    assert "--custom-trusted-root" in call
    good.write_text('{"planted": "attacker root"}\n')
    bad = run(linux_box, "--offline", str(release.directory), "--prefix", str(tmp_path / "p2"),
              script=script)  # fmt: skip
    assert bad.returncode == 1
    assert "does not match the trusted root pinned in this script" in bad.stderr
    assert len(linux_box.calls("gh")) == 1


def test_online_uses_the_tools_own_trust_root(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    release.add_trusted_root()  # published, but never fetched or used
    linux_box.fake("curl", FAKE_CURL)
    linux_box.fake("gh")
    result = run(linux_box, "--version", VERSION, "--prefix", str(prefix_of(linux_box)),
                 FAKE_CURL_ROOT=str(release.directory))  # fmt: skip
    assert_installed(linux_box, result, "linux-x64")
    (call,) = linux_box.calls("gh")
    assert "--custom-trusted-root" not in call
    assert not any(c[-1].endswith("trusted_root.jsonl") for c in linux_box.calls("curl"))


def test_gh_failure_refuses(linux_box: Sandbox, release, trust_root: Path) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64")
    linux_box.fake("gh")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--trusted-root", str(trust_root), FAKE_GH_EXIT="1",
    )  # fmt: skip
    assert result.returncode == 1
    assert "gh attestation verify failed" in result.stderr
    assert_nothing_installed(linux_box)


def test_offline_falls_back_to_cosign_when_gh_has_no_bundle(
    linux_box: Sandbox, release, trust_root: Path
) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64", attestation=False)
    linux_box.fake("gh")
    linux_box.fake("cosign")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--trusted-root", str(trust_root),
    )  # fmt: skip
    receipt = assert_installed(linux_box, result, "linux-x64")
    assert receipt["attestation"] == {"state": "verified", "method": "cosign"}
    assert linux_box.calls("gh") == []
    (call,) = linux_box.calls("cosign")
    assert call[0] == "verify-blob"
    assert call[1].endswith("/guardtrellis-0.3.0-linux-x64.tar.gz")
    flags = flag_pairs(call, 2)
    assert "--offline=true" in flags
    assert flags["--bundle"].endswith(".tar.gz.sigstore.json")
    assert flags["--certificate-identity"] == IDENTITY
    assert "--certificate-identity-regexp" not in flags
    assert flags["--certificate-oidc-issuer"] == ATT["oidc_issuer"]
    assert Path(flags["--trusted-root"]).name == "trusted_root.jsonl"


def test_cosign_failure_refuses(linux_box: Sandbox, release, trust_root: Path) -> None:  # type: ignore[no-untyped-def]
    release.add_sidecars("linux-x64", attestation=False)
    linux_box.fake("cosign")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--trusted-root", str(trust_root),
        FAKE_COSIGN_EXIT="1",
    )  # fmt: skip
    assert result.returncode == 1
    assert "cosign verify-blob failed" in result.stderr
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize("tool", ["gh", "cosign"])
def test_offline_refuses_when_the_bundle_is_missing(
    linux_box: Sandbox, release, tool: str, trust_root: Path
) -> None:  # type: ignore[no-untyped-def]
    linux_box.fake(tool)
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--trusted-root", str(trust_root),
    )  # fmt: skip
    assert result.returncode == 1
    assert "cannot verify the attestation" in result.stderr
    assert linux_box.calls(tool) == []
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize("planted", ["gh", "cosign"])
def test_never_runs_a_verifier_from_the_current_directory(
    linux_box: Sandbox, release, trust_root: Path, planted: str
) -> None:
    """Review 1, B2: a repo-planted gh in the cwd, reached via "", "." or a relative entry."""
    release.add_sidecars("linux-x64")
    marker = linux_box.root / "planted-ran"
    tool = linux_box.root / planted
    tool.write_text(f"#!/bin/sh\ntouch {marker}\nexit 0\n")
    tool.chmod(0o755)
    path = f":.:{linux_box.bin}:sub/..:"
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--trusted-root", str(trust_root), PATH=path,
    )  # fmt: skip
    assert result.returncode == 1
    assert "neither gh nor cosign" in result.stderr
    assert not marker.exists()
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


def _render(tmp_path: Path, release, trusted_root: Path | None = None) -> Path:  # type: ignore[no-untyped-def]
    import render

    if trusted_root is None:
        trusted_root = tmp_path / "release-trusted-root.jsonl"
        trusted_root.write_text('{"release": "root"}\n')
    out = tmp_path / "rendered"
    render.render_install_scripts(VERSION, release.sums, out, trusted_root)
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


# --- review 1: skip-attestation, TMPDIR, modes, the stable link ------------------------------


def test_skip_attestation_needs_an_independently_pinned_hash(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    """Review 1, S2: with nothing pinned, SHA256SUMS and the archive come from one place."""
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation", pin=False,
    )  # fmt: skip
    assert result.returncode == 1
    assert "--skip-attestation needs a pinned SHA-256" in result.stderr
    assert_nothing_installed(linux_box)


def test_a_wrong_archive_sha256_refuses(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation", "--archive-sha256", "ab" * 32,
    )  # fmt: skip
    assert result.returncode == 1
    assert "does not match the SHA-256 given with --archive-sha256" in result.stderr
    assert_nothing_installed(linux_box)


@pytest.mark.parametrize("value", ["relative-tmp", "./tmp"])
def test_a_relative_tmpdir_is_refused_quickly(linux_box: Sandbox, release, value: str) -> None:  # type: ignore[no-untyped-def]
    """Review 1, S4: this used to loop forever on `dirname .`."""
    (linux_box.root / "relative-tmp").mkdir()
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation", TMPDIR=value, timeout=20,
    )  # fmt: skip
    assert result.returncode == 1
    assert "TMPDIR must be an absolute path" in result.stderr


def _rebuild(archive: Path, root: str, edit) -> None:  # type: ignore[no-untyped-def]
    import tarfile

    members = []
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            data = tar.extractfile(member).read() if member.isfile() else None  # type: ignore[union-attr]
            members.append((member, data))
    with tarfile.open(archive, "w:gz") as tar:
        for member, data in members:
            edit(member)
            tar.addfile(member, io.BytesIO(data) if data is not None else None)


def test_installed_files_lose_setuid_sticky_and_group_or_world_write(
    linux_box: Sandbox, release
) -> None:  # type: ignore[no-untyped-def]
    root = CONFIG.archive_root(VERSION, "linux-x64")

    def loosen(member) -> None:  # type: ignore[no-untyped-def]
        if member.name == f"{root}/guardtrellis":
            member.mode = 0o6777
        elif member.isdir():
            member.mode = 0o1777

    _rebuild(release.archive("linux-x64"), root, loosen)
    release.rewrite_sums({p.name: gt_targets.sha256_file(p) for p in release.archives.values()})
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix_of(linux_box)), "--skip-attestation",
    )  # fmt: skip
    assert_installed(linux_box, result, "linux-x64")
    installed = (prefix_of(linux_box) / "bin" / "guardtrellis").resolve().parent
    for path in [installed, *installed.rglob("*")]:
        mode = path.lstat().st_mode
        assert not mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX), (path, oct(mode))
        assert not mode & (stat.S_IWGRP | stat.S_IWOTH), (path, oct(mode))
    assert os.access(installed / "guardtrellis", os.X_OK)


def test_a_stable_link_to_a_directory_is_refused(linux_box: Sandbox, release) -> None:  # type: ignore[no-untyped-def]
    """Review 1: mv -f onto a link that resolves to a directory moves into it."""
    prefix = prefix_of(linux_box)
    trap = prefix / "versions" / "0.2.9.AbCdEf" / "guardtrellis"
    trap.mkdir(parents=True)
    (prefix / "bin").mkdir()
    (prefix / "bin" / "guardtrellis").symlink_to("../versions/0.2.9.AbCdEf/guardtrellis")
    result = run(
        linux_box, "--version", VERSION, "--offline", str(release.directory),
        "--prefix", str(prefix), "--skip-attestation",
    )  # fmt: skip
    assert result.returncode == 1
    assert "points at a directory" in result.stderr
    assert list(trap.iterdir()) == []


MV_FAILING_ON_THE_STABLE_LINK = """#!/bin/sh
for last in "$@"; do :; done
case "$last" in */bin/guardtrellis) echo "mv: simulated failure" >&2; exit 1 ;; esac
exec {real_mv} "$@"
"""


def test_a_failed_swap_leaves_the_old_version_working(sandbox: Sandbox, tmp_path: Path) -> None:
    """Review 1, S3: the link is swapped by one rename; if that fails, nothing changed."""
    sandbox.fake_uname("Linux", "x86_64")
    first = build_release(tmp_path / "r1", VERSION, ["linux-x64"])
    second = build_release(tmp_path / "r2", "0.3.1", ["linux-x64"])
    prefix = prefix_of(sandbox)
    one = run(sandbox, "--version", VERSION, "--offline", str(first.directory),
              "--prefix", str(prefix), "--skip-attestation")  # fmt: skip
    assert one.returncode == 0, one.stderr
    stable = prefix / "bin" / "guardtrellis"
    before = os.readlink(stable)
    real_mv = os.path.realpath(shutil.which("mv", path=os.pathsep.join(SYSTEM_DIRS)) or "/bin/mv")
    (sandbox.bin / "mv").unlink()  # our own link in the sandbox, replaced by a failing wrapper
    sandbox.fake("mv", MV_FAILING_ON_THE_STABLE_LINK.format(real_mv=real_mv))
    two = run(sandbox, "--version", "0.3.1", "--offline", str(second.directory),
              "--prefix", str(prefix), "--skip-attestation")  # fmt: skip
    assert two.returncode == 1
    assert os.readlink(stable) == before
    ran = subprocess.run(
        [str(stable), "version", "--json"], capture_output=True, text=True, check=True
    )
    assert f'"version": "{VERSION}"' in ran.stdout
    names = sorted(p.name for p in (prefix / "versions").iterdir())
    assert names == [before.split("/")[2]], "the unused new copy is removed"
