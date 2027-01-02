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
    is_copy_of,
    read_receipt,
)
from _sandbox import SYSTEM_DIRS, require_tools, write_executable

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
            for tool in ("tar", "gzip", "chmod"):
                found = shutil.which(tool, path=os.pathsep.join(SYSTEM_DIRS)) or shutil.which(tool)
                assert found, f"{tool} is needed"
                (self.bin / tool).symlink_to(found)

    def fake(self, name: str) -> None:
        if ON_WINDOWS:
            assert self.fake_tool is not None
            shutil.copyfile(self.fake_tool, self.bin / f"{name}.exe")
            return
        write_executable(
            self.bin / name,
            "#!/bin/sh\n"
            f"{{ echo '--- {name}'; for a in \"$@\"; do printf '%s\\n' \"$a\"; done; }}"
            f' >>"$FAKE_LOG_DIR/{name}.log"\n'
            f'exit "${{FAKE_{name.upper()}_EXIT:-0}}"\n',
        )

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
        self, *args: str, script: Path = SCRIPT, pin: bool = True, timeout: int = 300, **env: str
    ) -> subprocess.CompletedProcess[str]:
        if (
            pin
            and "-SkipAttestation" in args
            and "-ArchiveSha256" not in args
            and "-Offline" in args
        ):
            # What a user does to skip the attestation: give the archive's hash out of band.
            offline = Path(args[args.index("-Offline") + 1])
            version = args[args.index("-Version") + 1] if "-Version" in args else VERSION
            archive = offline / CONFIG.archive_name(version, HOST)  # type: ignore[arg-type]
            if archive.is_file():
                args = (*args, "-ArchiveSha256", gt_targets.sha256_file(archive))
        # Windows PowerShell started from Python under PowerShell 7 (CI's shell) inherits 7's
        # PSModulePath and cannot autoload Get-FileHash; a user's shell has its own default.
        environ = (
            {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
            if ON_WINDOWS
            else {"HOME": str(self.home), "LC_ALL": "C"}
        )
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
            timeout=timeout,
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
    installed = Path(os.path.realpath(stable)).parent
    assert installed.parent == Path(os.path.realpath(box.prefix / "versions"))
    assert is_copy_of(installed.name, VERSION), installed.name
    assert (installed / "_internal" / "base_library.zip").is_file()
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
    assert receipt["manifest_sha256"] == gt_targets.sha256_file(
        installed / "guardtrellis-manifest.json"
    )
    assert list(box.tmp.iterdir()) == [], "the temporary work directory must be removed"
    return receipt


def assert_nothing_installed(box: Box) -> None:
    assert not stable_path(box).exists()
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
    versions = box.prefix / "versions"
    second_copy = Path(os.path.realpath(two.stdout.strip())).parent.name
    assert is_copy_of(second_copy, "0.3.1")
    (first_copy,) = (p.name for p in versions.iterdir() if p.name.startswith(f"{VERSION}."))
    again = box.run(
        "-Version", "0.3.1", "-Offline", str(second.directory), "-Prefix", str(box.prefix),
        "-SkipAttestation",
    )  # fmt: skip
    assert again.returncode == 0, again.stderr
    third_copy = Path(os.path.realpath(again.stdout.strip())).parent.name
    assert third_copy != second_copy, "a reinstall gets a fresh copy, so the path never dangles"
    assert sorted(p.name for p in versions.iterdir()) == sorted([first_copy, third_copy])


@pytest.fixture
def trust_root(tmp_path: Path) -> Path:
    """A trusted root the user chose, kept apart from the artifacts."""
    path = tmp_path / "chosen" / "trusted_root.jsonl"
    path.parent.mkdir()
    path.write_text('{"chosen": "by the user"}\n')
    return path


IDENTITY = f"https://github.com/guardtrellis/guardtrellis/.github/workflows/release-platform.yml@refs/tags/v{VERSION}"


def test_offline_gh_verification_binds_to_the_release(
    box: Box, tmp_path: Path, trust_root: Path
) -> None:
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    box.fake("gh")
    box.fake("cosign")
    result = box.run(*install_args(box, release, "-TrustedRoot", str(trust_root)))
    receipt = assert_installed(box, result)
    assert receipt["attestation"] == {"state": "verified", "method": "gh"}
    (call,) = box.calls("gh")
    assert call[:2] == ["attestation", "verify"]
    assert call[2].endswith(release.archive(HOST).name)  # type: ignore[arg-type]
    assert call[call.index("--repo") + 1] == ATT["repo"]
    assert call[call.index("--signer-workflow") + 1] == ATT["signer_workflow"]
    assert call[call.index("--source-ref") + 1] == f"refs/tags/v{VERSION}"
    assert "--deny-self-hosted-runners" in call
    assert call[call.index("--bundle") + 1].endswith(ATT["attestation_suffix"])
    assert Path(call[call.index("--custom-trusted-root") + 1]).name == ATT["trusted_root"]
    assert box.calls("cosign") == []


def test_offline_falls_back_to_cosign(box: Box, tmp_path: Path, trust_root: Path) -> None:
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST, attestation=False)  # type: ignore[arg-type]
    box.fake("gh")
    box.fake("cosign")
    receipt = assert_installed(
        box, box.run(*install_args(box, release, "-TrustedRoot", str(trust_root)))
    )
    assert receipt["attestation"] == {"state": "verified", "method": "cosign"}
    (call,) = box.calls("cosign")
    assert call[0] == "verify-blob"
    assert "--offline=true" in call
    assert call[call.index("--certificate-identity") + 1] == IDENTITY
    assert "--certificate-identity-regexp" not in call
    assert call[call.index("--certificate-oidc-issuer") + 1] == ATT["oidc_issuer"]
    assert call[call.index("--bundle") + 1].endswith(ATT["signature_suffix"])


@pytest.mark.parametrize("tool", ["gh", "cosign"])
def test_a_trust_root_planted_with_the_artifacts_is_never_used(
    box: Box, tmp_path: Path, tool: str
) -> None:
    """Review 1, B1."""
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    release.add_trusted_root()
    box.fake(tool)
    result = box.run(*install_args(box, release))
    assert result.returncode == 1
    assert "needs a trusted root" in result.stderr
    assert box.calls(tool) == []
    assert_nothing_installed(box)


def test_a_pinned_trust_root_is_taken_from_the_artifacts_only_if_it_matches(
    box: Box, tmp_path: Path
) -> None:
    import render

    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    good = release.add_trusted_root()
    render.render_install_scripts(VERSION, release.sums, tmp_path / "rendered", good)
    script = tmp_path / "rendered" / "install.ps1"
    box.fake("gh")
    ok = box.run("-Offline", str(release.directory), "-Prefix", str(box.prefix), script=script)
    assert_installed(box, ok)
    (call,) = box.calls("gh")
    assert "--custom-trusted-root" in call
    good.write_text('{"planted": "attacker root"}\n')
    bad = box.run(
        "-Offline", str(release.directory), "-Prefix", str(tmp_path / "p2"), script=script
    )
    assert bad.returncode == 1
    assert "does not match the trusted root pinned in this script" in bad.stderr
    assert len(box.calls("gh")) == 1


def test_skip_attestation_needs_an_independently_pinned_hash(box: Box, tmp_path: Path) -> None:
    """Review 1, S2."""
    release = make_release(tmp_path / "release")
    result = box.run(*install_args(box, release, "-SkipAttestation"), pin=False)
    assert result.returncode == 1
    assert "-SkipAttestation needs a pinned SHA-256" in result.stderr
    assert_nothing_installed(box)


def test_a_wrong_archive_sha256_refuses(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    result = box.run(*install_args(box, release, "-SkipAttestation", "-ArchiveSha256", "ab" * 32))
    assert result.returncode == 1
    assert "does not match the SHA-256 given with -ArchiveSha256" in result.stderr
    assert_nothing_installed(box)


@pytest.mark.skipif(ON_WINDOWS, reason="TMPDIR is the POSIX temp variable")
def test_a_relative_tmpdir_is_refused(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    (box.root / "relative-tmp").mkdir()
    result = box.run(
        *install_args(box, release, "-SkipAttestation"), TMPDIR="relative-tmp", timeout=60
    )
    assert result.returncode == 1
    assert "TMPDIR must be an absolute path" in result.stderr


@pytest.mark.parametrize("planted", ["gh", "cosign"])
def test_never_runs_a_verifier_from_the_current_directory(
    box: Box, tmp_path: Path, trust_root: Path, planted: str
) -> None:
    """Review 1, B2: a repo-planted gh (gh, gh.exe or gh.cmd) in the cwd."""
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    marker = box.root / "planted-ran"
    for name in (planted, f"{planted}.cmd", f"{planted}.exe", f"{planted}.bat"):
        tool = box.root / name
        tool.write_text(
            f"#!/bin/sh\ntouch '{marker}'\nexit 0\n"
            if "." not in name
            else f'echo x> "{marker}"\r\n'
        )
        tool.chmod(0o755)
    path = os.pathsep.join(["", ".", "sub" + os.sep + "..", str(box.bin)])
    if ON_WINDOWS:
        path += os.pathsep + os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    result = box.run(*install_args(box, release, "-TrustedRoot", str(trust_root)), PATH=path)
    assert result.returncode == 1
    assert "neither gh nor cosign" in result.stderr
    assert not marker.exists()
    assert_nothing_installed(box)


@pytest.mark.skipif(ON_WINDOWS, reason="file modes are POSIX")
def test_installed_files_lose_setuid_sticky_and_group_or_world_write(
    box: Box, tmp_path: Path
) -> None:
    import io
    import stat
    import tarfile

    release = make_release(tmp_path / "release")
    archive = release.archive(HOST)  # type: ignore[arg-type]
    root = CONFIG.archive_root(VERSION, HOST)  # type: ignore[arg-type]
    with tarfile.open(archive, "r:gz") as tar:
        members = [(m, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()]  # type: ignore[union-attr]
    with tarfile.open(archive, "w:gz") as tar:
        for member, data in members:
            member.mode = (
                0o6777
                if member.name == f"{root}/guardtrellis"
                else (0o1777 if member.isdir() else member.mode)
            )
            tar.addfile(member, io.BytesIO(data) if data is not None else None)
    release.rewrite_sums({p.name: gt_targets.sha256_file(p) for p in release.archives.values()})
    assert_installed(box, box.run(*install_args(box, release, "-SkipAttestation")))
    installed = Path(os.path.realpath(stable_path(box))).parent
    for path in [installed, *installed.rglob("*")]:
        mode = path.lstat().st_mode
        assert not mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX), (path, oct(mode))
        assert not mode & (stat.S_IWGRP | stat.S_IWOTH), (path, oct(mode))


@pytest.mark.skipif(ON_WINDOWS, reason="the POSIX stable link")
def test_a_stable_link_to_a_directory_is_refused(box: Box, tmp_path: Path) -> None:
    release = make_release(tmp_path / "release")
    trap = box.prefix / "versions" / "0.2.9.AbCdEf" / "guardtrellis"
    trap.mkdir(parents=True)
    (box.prefix / "bin").mkdir()
    (box.prefix / "bin" / "guardtrellis").symlink_to("../versions/0.2.9.AbCdEf/guardtrellis")
    result = box.run(*install_args(box, release, "-SkipAttestation"))
    assert result.returncode == 1
    assert "points at a directory" in result.stderr
    assert list(trap.iterdir()) == []


SWAP_FAILS = """
$installArgs = @{{ Version = '{version}'; Offline = '{offline}'; Prefix = '{prefix}' }}
. '{script}' @installArgs -SkipAttestation -ArchiveSha256 '{sha}'
function {swap} {{ throw 'simulated failure while switching the stable path' }}
try {{ Install-GuardTrellis | Out-Null; exit 0 }}
catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}
"""


def test_a_failed_swap_leaves_the_old_version_working(box: Box, tmp_path: Path) -> None:
    """Review 1, S3: the switch is one operation; if it fails, the old version still runs."""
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
    assert one.returncode == 0, one.stderr
    stable = Path(one.stdout.strip())
    before = os.path.realpath(stable)
    probe = tmp_path / "swap-fails.ps1"
    archive = second.archive(HOST)  # type: ignore[arg-type]
    probe.write_text(SWAP_FAILS.format(
        script=SCRIPT, version="0.3.1", offline=second.directory, prefix=box.prefix,
        sha=gt_targets.sha256_file(archive),
        swap="Set-GtJunctionTarget" if ON_WINDOWS else "Move-GtLinkIntoPlace",
    ))  # fmt: skip
    result = box.run(script=probe)
    assert result.returncode == 1
    assert "simulated failure" in result.stderr
    assert os.path.realpath(stable) == before
    ran = subprocess.run(
        [str(stable), "version", "--json"], capture_output=True, text=True, check=True
    )
    assert f'"version": "{VERSION}"' in ran.stdout
    names = sorted(p.name for p in (box.prefix / "versions").iterdir())
    assert names == [Path(before).parent.name], "the unused new copy is removed"


@pytest.mark.skipif(not ON_WINDOWS, reason="junctions are Windows-only")
def test_windows_upgrade_retargets_the_junction_in_place(box: Box, tmp_path: Path) -> None:
    """Review 1, S3: the current junction is never deleted, so current\guardtrellis.exe
    always exists; it is pointed at the new copy in one call."""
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
    assert one.returncode == 0, one.stderr
    current = box.prefix / "current"
    created = current.lstat().st_ctime_ns
    two = box.run(
        "-Version",
        "0.3.1",
        "-Offline",
        str(second.directory),
        "-Prefix",
        str(box.prefix),
        "-SkipAttestation",
    )
    assert two.returncode == 0, two.stderr
    assert current.lstat().st_ctime_ns == created, "the same junction, retargeted"
    assert is_copy_of(Path(os.path.realpath(current)).name, "0.3.1")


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
def test_refuses_when_verification_fails(
    box: Box, tmp_path: Path, tool: str, trust_root: Path
) -> None:
    release = make_release(tmp_path / "release")
    release.add_sidecars(HOST)  # type: ignore[arg-type]
    box.fake(tool)
    args = install_args(box, release, "-TrustedRoot", str(trust_root))
    result = box.run(*args, **{f"FAKE_{tool.upper()}_EXIT": "1"})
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
    root = tmp_path / "trusted_root.jsonl"
    root.write_text("{}\n")
    render.render_install_scripts(VERSION, release.sums, tmp_path / "rendered", root)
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
