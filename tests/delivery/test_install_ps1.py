"""install/install.ps1, run for real against fake releases on disk (WS1.5).

Runs under every PowerShell found: pwsh (PowerShell 7) anywhere, and Windows PowerShell 5.1
on Windows. Without either, every test skips with the reason (GT_REQUIRE_TOOLS=1 fails
instead). On Windows the fake binary and the fake gh/cosign are tiny compiled programs.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import gt_targets
import pytest
from _release import (
    CONFIG,
    INSTALL,
    ON_WINDOWS,
    FakeRelease,
    build_release,
    fake_binary_script,
    fake_windows_exe,
    host_target,
    read_receipt,
)
from _sandbox import SYSTEM_DIRS, require_tools

SCRIPT = INSTALL / "install.ps1"
VERSION = "0.3.0"
ATT = CONFIG.section("attestation")


def _powershells() -> list[str]:
    found = []
    for name in ("pwsh", "powershell.exe") if ON_WINDOWS else ("pwsh",):
        path = shutil.which(name)
        if path:
            found.append(path)
    return found


POWERSHELLS = _powershells()
pytestmark = pytest.mark.skipif(
    not POWERSHELLS and not require_tools(),
    reason="no PowerShell found: install pwsh (PowerShell 7) to run these tests",
)
if not POWERSHELLS and require_tools():
    raise RuntimeError("GT_REQUIRE_TOOLS=1 but no PowerShell (pwsh) is installed")

HOST = host_target()

_FAKE_TOOL_CS = r"""
using System;
using System.IO;
public static class FakeTool {
    public static int Main(string[] args) {
        string name = Path.GetFileNameWithoutExtension(Environment.GetCommandLineArgs()[0]);
        string logs = Environment.GetEnvironmentVariable("FAKE_LOG_DIR");
        string log = Path.Combine(logs, name + ".log");
        using (StreamWriter w = File.AppendText(log)) {
            w.WriteLine("--- " + name);
            foreach (string a in args) { w.WriteLine(a); }
        }
        string var = "FAKE_" + name.ToUpperInvariant() + "_EXIT";
        string code = Environment.GetEnvironmentVariable(var);
        return string.IsNullOrEmpty(code) ? 0 : int.Parse(code);
    }
}
"""


@pytest.fixture(scope="session")
def compiled_fake_tool(tmp_path_factory: pytest.TempPathFactory) -> Path | None:
    if not ON_WINDOWS:
        return None
    directory = tmp_path_factory.mktemp("fake-tool")
    exe = directory / "faketool.exe"
    src = directory / "faketool.cs"
    src.write_text(_FAKE_TOOL_CS, encoding="utf-8")
    command = (
        f"Add-Type -OutputType ConsoleApplication -OutputAssembly '{exe}' "
        f"-TypeDefinition ([IO.File]::ReadAllText('{src}'))"
    )
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        check=True,
        timeout=180,
    )
    return exe


class Box:
    def __init__(self, root: Path, shell: str, fake_tool: Path | None) -> None:
        self.root = root
        self.shell = shell
        self.fake_tool = fake_tool
        self.bin = root / "bin"
        self.logs = root / "logs"
        self.tmp = root / "tmp"
        self.home = root / "home"
        for directory in (self.bin, self.logs, self.tmp, self.home):
            directory.mkdir()
        self.prefix = root / "prefix"
        self.env: dict[str, str] = {}
        if not ON_WINDOWS:
            for tool in ("tar", "gzip"):
                found = shutil.which(tool, path=os.pathsep.join(SYSTEM_DIRS)) or shutil.which(tool)
                assert found, f"{tool} is needed"
                (self.bin / tool).symlink_to(found)

    def fake(self, name: str) -> None:
        if ON_WINDOWS:
            assert self.fake_tool is not None
            shutil.copyfile(self.fake_tool, self.bin / f"{name}.exe")
            return
        path = self.bin / name
        path.write_text(
            "#!/bin/sh\n"
            f"{{ echo '--- {name}'; for a in \"$@\"; do printf '%s\\n' \"$a\"; done; }}"
            f' >>"$FAKE_LOG_DIR/{name}.log"\n'
            f'exit "${{FAKE_{name.upper()}_EXIT:-0}}"\n',
            encoding="utf-8",
        )
        path.chmod(0o755)

    def calls(self, name: str) -> list[list[str]]:
        log = self.logs / f"{name}.log"
        if not log.exists():
            return []
        calls: list[list[str]] = []
        for line in log.read_text(encoding="utf-8").splitlines():
            if line == f"--- {name}":
                calls.append([])
            else:
                calls[-1].append(line)
        return calls

    def run(
        self, *args: str, script: Path = SCRIPT, **env: str
    ) -> subprocess.CompletedProcess[str]:
        environ = dict(os.environ) if ON_WINDOWS else {"HOME": str(self.home), "LC_ALL": "C"}
        path = [str(self.bin)]
        if ON_WINDOWS:
            path.append(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32"))
        environ.update(
            {
                "PATH": os.pathsep.join(path),
                "FAKE_LOG_DIR": str(self.logs),
                "TMPDIR": str(self.tmp),
                "TEMP": str(self.tmp),
                "TMP": str(self.tmp),
                "LOCALAPPDATA": str(self.home / "AppData" / "Local"),
                "POWERSHELL_TELEMETRY_OPTOUT": "1",
                "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            }
        )
        environ.update(self.env)
        environ.update(env)
        command = [self.shell, "-NoProfile", "-NonInteractive"]
        if ON_WINDOWS:
            command += ["-ExecutionPolicy", "Bypass"]
        return subprocess.run(
            [*command, "-File", str(script), *args],
            env=environ,
            capture_output=True,
            text=True,
            timeout=300,
            cwd=self.root,
        )


@pytest.fixture(params=POWERSHELLS or ["pwsh"], ids=lambda p: Path(p).stem)
def box(request: pytest.FixtureRequest, tmp_path: Path, compiled_fake_tool: Path | None) -> Box:
    if HOST is None:
        pytest.skip("this machine has no release target")
    return Box(tmp_path, request.param, compiled_fake_tool)


def make_release(directory: Path, version: str = VERSION, **kwargs) -> FakeRelease:  # type: ignore[no-untyped-def]
    binary = kwargs.pop("binary", None)
    reported = kwargs.pop("reported", None)
    exit_code = kwargs.pop("exit_code", 0)
    assert HOST is not None
    if binary is None:
        if CONFIG.target(HOST).is_windows:
            exe = directory.parent / f"fake-{version}-{reported}-{exit_code}.exe"
            if not exe.exists():
                fake_windows_exe(exe, version, exit_code=exit_code, reported=reported)
            binary = {HOST: exe}
        else:
            binary = {HOST: fake_binary_script(version, exit_code=exit_code, reported=reported)}
    return build_release(directory, version, binary=binary, **kwargs)


def stable_path(box: Box) -> Path:
    prefix = box.prefix.resolve()
    exe = CONFIG.target(HOST).executable  # type: ignore[arg-type]
    if ON_WINDOWS:
        return prefix / "current" / exe
    return prefix / "bin" / exe


def assert_installed(box: Box, result: subprocess.CompletedProcess[str]) -> dict:
    assert result.returncode == 0, result.stdout + result.stderr
    stable = stable_path(box)
    printed = result.stdout.strip()
    assert result.stdout.count("\n") == 1, (
        "stdout must hold only the absolute path for hook configs"
    )
    # Resolve-Path keeps links and short names in the prefix (/var on macOS, RUNNER~1 on
    # Windows), so compare real paths; the printed one must still be absolute.
    assert os.path.isabs(printed)
    assert Path(printed).name == stable.name and Path(printed).parent.name == stable.parent.name
    assert os.path.realpath(Path(printed).parent.parent) == os.path.realpath(stable.parent.parent)
    installed = box.prefix.resolve() / "versions" / VERSION
    assert (installed / "_internal" / "base_library.zip").is_file()
    assert os.path.realpath(stable) == os.path.realpath(installed / CONFIG.target(HOST).executable)  # type: ignore[arg-type]
    ran = subprocess.run(
        [str(stable), "version", "--json"], capture_output=True, text=True, check=True
    )
    assert f'"version": "{VERSION}"' in ran.stdout
    receipt = read_receipt(installed)
    assert receipt["version"] == VERSION
    assert receipt["target"] == HOST
    assert receipt["tool"] == "install.ps1"
    assert receipt["stable_path"] == printed
    assert receipt["binary_sha256"] == gt_targets.sha256_file(
        installed / CONFIG.target(HOST).executable
    )  # type: ignore[arg-type]
    assert list(box.tmp.iterdir()) == [], "the temporary work directory must be removed"
    return receipt


def assert_nothing_installed(box: Box) -> None:
    assert not stable_path(box).exists()
    assert not (box.prefix / "versions" / VERSION).exists()
    if (box.prefix / "versions").exists():
        assert [p.name for p in (box.prefix / "versions").iterdir()] == []
    assert list(box.tmp.iterdir()) == []


def install_args(box: Box, release, *extra: str) -> list[str]:  # type: ignore[no-untyped-def]
    return [
        "-Version",
        VERSION,
        "-Offline",
        str(release.directory),
        "-Prefix",
        str(box.prefix),
        *extra,
    ]


# --- success -----------------------------------------------------------------------------------


def test_offline_install_on_this_machine(box: Box, tmp_path: Path) -> None:
    """The done-when check: a real offline install on the machine running the tests."""
    release = make_release(tmp_path / "release")
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    receipt = assert_installed(box, result)
    assert receipt["attestation"] == {"state": "skipped", "method": "none"}
    assert receipt["source"] == "offline"
    assert receipt["archive_sha256"] == gt_targets.sha256_file(release.archive(HOST))  # type: ignore[arg-type]
    assert "NOT checked" in result.stderr


def test_upgrade_keeps_the_hook_path_stable(box: Box, tmp_path: Path) -> None:
    first = make_release(tmp_path / "r1")
    second = make_release(tmp_path / "r2", "0.3.1")
    one = box.run(
        "-Version",
        VERSION,
        "-Offline",
        str(first.directory),
        "-Prefix",
        str(box.prefix),
        "-SkipAttestation",
    )
    two = box.run(
        "-Version",
        "0.3.1",
        "-Offline",
        str(second.directory),
        "-Prefix",
        str(box.prefix),
        "-SkipAttestation",
    )
    assert one.returncode == two.returncode == 0, one.stderr + two.stderr
    assert one.stdout == two.stdout
    installed = box.prefix.resolve() / "versions" / "0.3.1" / CONFIG.target(HOST).executable  # type: ignore[arg-type]
    assert os.path.realpath(two.stdout.strip()) == os.path.realpath(installed)
    again = box.run(
        "-Version",
        "0.3.1",
        "-Offline",
        str(second.directory),
        "-Prefix",
        str(box.prefix),
        "-SkipAttestation",
    )
    assert again.returncode == 0, again.stderr
    assert sorted(p.name for p in (box.prefix / "versions").iterdir()) == [VERSION, "0.3.1"]


def test_offline_gh_verification_uses_the_bundle(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    release.add_trusted_root()
    box.fake("gh")
    box.fake("cosign")
    receipt = assert_installed(box, box.run(*install_args(box, release)))
    assert receipt["attestation"] == {"state": "verified", "method": "gh"}
    (call,) = box.calls("gh")
    assert call[:2] == ["attestation", "verify"]
    assert call[2].endswith(release.archive(HOST).name)  # type: ignore[arg-type]
    pairs = dict(zip(call[3::2], call[4::2], strict=True))
    assert pairs["--repo"] == ATT["repo"]
    assert pairs["--signer-workflow"] == ATT["signer_workflow"]
    assert pairs["--bundle"].endswith(ATT["attestation_suffix"])
    assert pairs["--custom-trusted-root"].endswith(ATT["trusted_root"])
    assert box.calls("cosign") == []


def test_offline_falls_back_to_cosign(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST, attestation=False)  # type: ignore[arg-type]
    box.fake("gh")
    box.fake("cosign")
    receipt = assert_installed(box, box.run(*install_args(box, release)))
    assert receipt["attestation"] == {"state": "verified", "method": "cosign"}
    (call,) = box.calls("cosign")
    assert call[0] == "verify-blob"
    assert "--offline=true" in call
    assert (
        call[call.index("--certificate-identity-regexp") + 1] == ATT["certificate_identity_regexp"]
    )
    assert call[call.index("--certificate-oidc-issuer") + 1] == ATT["oidc_issuer"]
    assert call[call.index("--bundle") + 1].endswith(ATT["signature_suffix"])


# --- refusals ---------------------------------------------------------------------------------


def test_refuses_a_tampered_archive(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    archive = release.archive(HOST)  # type: ignore[arg-type]
    data = bytearray(archive.read_bytes())
    data[len(data) // 2] ^= 0xFF
    archive.write_bytes(bytes(data))
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert "checksum mismatch" in result.stderr
    assert result.stdout == ""
    assert_nothing_installed(box)


def test_refuses_when_the_checksum_is_missing(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    sums = release.current_sums()
    del sums[release.archive(HOST).name]  # type: ignore[arg-type]
    release.rewrite_sums(sums)
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert "has no checksum for" in result.stderr
    assert_nothing_installed(box)


def test_refuses_when_sha256sums_is_missing(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    release.sums.unlink()
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert "has no SHA256SUMS" in result.stderr
    assert_nothing_installed(box)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda text: text + "not a checksum line\n", "malformed"),
        (lambda text: text.replace("  ", "\t", 1), "malformed"),
    ],
    ids=["junk-line", "bad-separator"],
)
def test_refuses_a_malformed_sha256sums(box: Box, tmp_path: Path, mutate, message: str) -> None:  # type: ignore[no-untyped-def]
    release = make_release(tmp_path / "release")
    release.rewrite_sums(raw=mutate(release.sums.read_text()))
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert message in result.stderr
    assert_nothing_installed(box)


def test_refuses_a_conflicting_duplicate(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    name = release.archive(HOST).name  # type: ignore[arg-type]
    release.rewrite_sums(raw=release.sums.read_text() + "00" * 32 + f"  {name}\n")
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert "twice with different hashes" in result.stderr


def test_refuses_an_unknown_target(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    result = box.run(*install_args(box, release, "-SkipAttestation", "-Target", "freebsd-x64"))
    assert result.returncode == 1
    assert "unknown target: freebsd-x64" in result.stderr
    assert_nothing_installed(box)


def test_refuses_a_target_for_another_os(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    other = "linux-x64" if ON_WINDOWS else "windows-x64"
    result = box.run(*install_args(box, release, "-SkipAttestation", "-Target", other))
    assert result.returncode == 1
    assert "does not run on this operating system" in result.stderr


def test_refuses_without_gh_or_cosign_unless_skipped(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    result = box.run(*install_args(box, release))
    assert result.returncode == 1
    assert "neither gh nor cosign" in result.stderr
    assert "-SkipAttestation" in result.stderr
    assert_nothing_installed(box)


@pytest.mark.parametrize("tool", ["gh", "cosign"])
def test_refuses_when_verification_fails(box: Box, tmp_path: Path, tool: str) -> None:
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    box.fake(tool)
    result = box.run(*install_args(box, release), **{f"FAKE_{tool.upper()}_EXIT": "1"})
    assert result.returncode == 1
    assert "failed for" in result.stderr
    assert_nothing_installed(box)


@pytest.mark.parametrize(
    ("reported", "exit_code", "message"),
    [("0.2.9", 0, "does not report version 0.3.0"), (VERSION, 1, "does not run on this machine")],
)
def test_refuses_a_binary_that_does_not_run_or_has_the_wrong_version(
    box: Box, tmp_path: Path, reported: str, exit_code: int, message: str
) -> None:
    release = make_release(tmp_path / "release", reported=reported, exit_code=exit_code)
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert message in result.stderr
    assert_nothing_installed(box)


def test_refuses_an_unexpected_top_level_entry(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release", extra_top_level={"evil.txt": b"x"})
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert "unexpected top-level entry: evil.txt" in result.stderr
    assert_nothing_installed(box)


@pytest.mark.parametrize(
    "args",
    [["-Version", "../../etc"], ["-Version", "1.2"], ["-Version", "1.2.3;id"], []],
    ids=["traversal", "two-part", "injection", "unpinned"],
)
def test_usage_errors_exit_2(box: Box, args: list[str]) -> None:
    result = box.run(*args)
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""


def test_rendered_copy_refuses_a_consistent_but_swapped_release(box: Box, tmp_path: Path) -> None:
    import render

    release = make_release(tmp_path / "release")
    render.render_install_scripts(VERSION, release.sums, tmp_path / "rendered")
    script = tmp_path / "rendered" / "install.ps1"
    forged = make_release(tmp_path / "forged", extra_top_level={"x": b"forged"})
    bad = box.run(
        "-Offline",
        str(forged.directory),
        "-Prefix",
        str(box.prefix),
        "-SkipAttestation",
        script=script,
    )
    assert bad.returncode == 1
    assert "does not match the hash pinned" in bad.stderr
    good = box.run(
        "-Offline",
        str(release.directory),
        "-Prefix",
        str(box.prefix),
        "-SkipAttestation",
        script=script,
    )
    receipt = assert_installed(box, good)
    assert receipt["sha256sums_pinned"] is True


# --- the platform table, through the script's own function --------------------------------


def test_platform_table_matches_targets_toml(tmp_path: Path) -> None:
    shell = POWERSHELLS[0] if POWERSHELLS else pytest.skip("no PowerShell")
    cases: list[tuple[str, str, str]] = []
    for name, target in CONFIG.targets.items():
        for pair in target.raw.get("uname", []):
            system, machine = pair.split("/")
            cases.append((system, machine, name))
        for arch in target.raw.get("windows_arch", []):
            cases.append(("Windows", arch, name))
    cases += [
        ("Windows", "ARM64", ""),
        ("Windows", "X86", ""),
        ("FreeBSD", "X64", ""),
        ("Linux", "RISCV64", ""),
    ]
    lines = [f". '{SCRIPT}'"]
    for system, machine, _ in cases:
        lines.append(f"Write-Output (\"[\" + (Get-GtTargetFor '{system}' '{machine}') + \"]\")")
    probe = tmp_path / "probe.ps1"
    probe.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-File", str(probe)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    got = [line.strip()[1:-1] for line in result.stdout.splitlines() if line.startswith("[")]
    assert got == [expected for _, _, expected in cases]
