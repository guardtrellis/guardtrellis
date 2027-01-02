"""Links planted where the installers, renderers and builders write are refused (WS1.5).

Each test plants a symbolic link (or junction) at a write location, pointing at an `outside`
directory in the test's own temp dir, runs the real script, and checks that it refused and
that nothing outside changed. The session guard (_guard.py) separately checks that no
system path or real-HOME path changed. Targets that would be system paths only ever point at
places where a write cannot succeed (/proc on Linux, the sealed /System on macOS), so even a
regression could not write there.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import _guard
import gt_targets
import pytest
import render
from _release import (
    CONFIG,
    INSTALL,
    ON_WINDOWS,
    PACKAGING,
    build_release,
    host_target,
)
from _sandbox import FAKE_LDD, SYSTEM_DIRS, SYSTEM_TOOLS, Sandbox, tool_or_skip

sys.path.insert(0, str(PACKAGING / "sbom"))
sys.path.insert(0, str(PACKAGING / "vsix"))
sys.path.insert(0, str(PACKAGING / "macos"))
import build_pkg  # noqa: E402
import build_platform_vsix as bpv  # noqa: E402
import gt_sbom  # noqa: E402

VERSION = "0.3.0"
HOST = host_target()
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "vscode-extension"
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
NOBODY = 65534
if sys.platform.startswith("linux"):
    UNWRITABLE_SYSTEM = "/proc/guardtrellis-test"
elif sys.platform == "darwin":
    UNWRITABLE_SYSTEM = "/System/Library/guardtrellis-test"
else:
    UNWRITABLE_SYSTEM = ""

posix_only = pytest.mark.skipif(ON_WINDOWS, reason="POSIX links; Windows junctions are below")


def tree(path: Path) -> _guard.State:
    return _guard.snapshot([path, *path.rglob("*")]) if path.exists() else {}


@pytest.fixture
def outside(tmp_path: Path) -> Path:
    """A directory no install should touch, with a file in it."""
    directory = tmp_path / "outside"
    directory.mkdir()
    (directory / "guardtrellis").write_text("sentinel\n")
    return directory


class Installer:
    """Runs install.sh or install.ps1 offline in a sandbox with its own HOME and TMPDIR."""

    def __init__(self, kind: str, root: Path) -> None:
        self.kind = kind
        self.root = root
        root.mkdir()
        self.home = root / "home"
        self.tmp = root / "tmp"
        self.home.mkdir()
        self.tmp.mkdir()
        self.box = Sandbox(
            root=root, bin=root / "bin", home=self.home, tmp=self.tmp, logs=root / "logs"
        )
        self.box.bin.mkdir()
        self.box.logs.mkdir()
        for tool in SYSTEM_TOOLS:
            self.box.link(tool)
        if kind == "sh":
            self.box.fake("ldd", FAKE_LDD)
            self.box.fake_uname("Linux", "x86_64")
            self.target = "linux-x64"
        else:
            self.pwsh = tool_or_skip("pwsh", "PowerShell 7 runs install.ps1")
            assert HOST is not None
            self.target = HOST

    @property
    def default_prefix(self) -> Path:
        return self.home / ".local" / "share" / "guardtrellis"

    def run(
        self, release: Path, prefix: Path | str | None, *extra: str, **env: str
    ) -> subprocess.CompletedProcess[str]:
        environ = {
            "PATH": str(self.box.bin),
            "HOME": str(self.home),
            "TMPDIR": str(self.tmp),
            "LC_ALL": "C",
        }
        environ.update(self.box.env)
        environ.update(env)
        if self.kind == "sh":
            command = [
                "/bin/sh",
                str(INSTALL / "install.sh"),
                "--version",
                VERSION,
                "--offline",
                str(release),
            ]
            command += [
                "--skip-attestation",
                *(["--prefix", str(prefix)] if prefix is not None else []),
            ]
        else:
            environ["POWERSHELL_TELEMETRY_OPTOUT"] = "1"
            command = [
                self.pwsh,
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(INSTALL / "install.ps1"),
            ]
            command += ["-Version", VERSION, "-Offline", str(release), "-SkipAttestation"]
            command += ["-Prefix", str(prefix)] if prefix is not None else []
        # --skip-attestation needs an independently pinned hash: the user's out-of-band copy.
        archive = Path(release) / CONFIG.archive_name(VERSION, self.target)
        if archive.is_file():
            pin = gt_targets.sha256_file(archive)
            command += ["--archive-sha256", pin] if self.kind == "sh" else ["-ArchiveSha256", pin]
        command += list(extra)
        return subprocess.run(
            command, env=environ, capture_output=True, text=True, timeout=300, cwd=self.root
        )


@pytest.fixture(params=["sh", "pwsh"])
def installer(request: pytest.FixtureRequest, tmp_path: Path) -> Installer:
    if ON_WINDOWS:
        pytest.skip("the POSIX installers' link tests")
    return Installer(request.param, tmp_path / "box")


@pytest.fixture
def release(tmp_path: Path) -> Path:
    return build_release(tmp_path / "release", VERSION).directory


def refused(result: subprocess.CompletedProcess[str], *messages: str) -> None:
    assert result.returncode == 1, result.stdout + result.stderr
    assert result.stdout == ""
    for message in messages:
        assert message in result.stderr, result.stderr


# --- the installers: links inside the prefix ----------------------------------------------


@posix_only
@pytest.mark.parametrize("where", ["versions", "bin"])
def test_refuses_a_linked_directory_in_the_prefix(
    installer: Installer, release: Path, outside: Path, where: str
) -> None:
    prefix = installer.root / "prefix"
    (prefix / where).parent.mkdir(parents=True, exist_ok=True)
    (prefix / where).symlink_to(outside, target_is_directory=True)
    before = tree(outside)
    result = installer.run(release, prefix)
    refused(result, "refusing to install through it")
    assert tree(outside) == before
    assert not (prefix / "bin" / "guardtrellis").exists() or where == "bin"
    if where == "bin":
        assert not (prefix / "versions").exists() or list((prefix / "versions").iterdir()) == []


@posix_only
@pytest.mark.parametrize(
    "link",
    ["file", "directory", "../versions/../../outside/guardtrellis", "../versions/./guardtrellis"],
    ids=["to-a-file", "to-a-directory", "crafted-climb", "crafted-dot"],
)
def test_refuses_a_stable_path_it_did_not_make(
    installer: Installer, release: Path, outside: Path, link: str
) -> None:
    prefix = installer.root / "prefix"
    (prefix / "bin").mkdir(parents=True)
    target = {"file": str(outside / "guardtrellis"), "directory": str(outside)}.get(link, link)
    (prefix / "bin" / "guardtrellis").symlink_to(target)
    before = tree(outside)
    result = installer.run(release, prefix)
    refused(result, "not a link this installer made")
    assert tree(outside) == before
    assert os.readlink(prefix / "bin" / "guardtrellis") == target
    assert not (prefix / "versions").exists() or list((prefix / "versions").iterdir()) == []


@posix_only
def test_refuses_a_regular_file_at_the_stable_path(installer: Installer, release: Path) -> None:
    prefix = installer.root / "prefix"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "bin" / "guardtrellis").write_text("someone else's\n")
    refused(installer.run(release, prefix), "not a link this installer made")
    assert (prefix / "bin" / "guardtrellis").read_text() == "someone else's\n"


@posix_only
def test_links_at_temporary_names_are_left_alone(
    installer: Installer, release: Path, outside: Path
) -> None:
    """Temporary names are random (mktemp, GUIDs), so planted ones are never used or removed."""
    prefix = installer.root / "prefix"
    first = installer.run(release, prefix)
    assert first.returncode == 0, first.stderr
    planted = [
        prefix / "versions" / VERSION,
        prefix / "versions" / f"{VERSION}.AAAAAA",
        prefix / "versions" / ".staging.AAAAAA",
        prefix / "versions" / ".old.AAAAAA",
        prefix / "bin" / ".link.AAAAAA",
        prefix / "bin" / ".guardtrellis.1234",
        installer.tmp / "guardtrellis-install.AAAAAA",
    ]
    for path in planted:
        path.symlink_to(outside, target_is_directory=True)
    before = tree(outside)
    again = installer.run(release, prefix)  # a reinstall also sets the old version aside
    assert again.returncode == 0, again.stderr
    assert tree(outside) == before
    for path in planted:
        assert path.is_symlink() and os.readlink(path) == str(outside)


# --- the installers: where the prefix itself points -----------------------------------------


@posix_only
def test_default_prefix_linked_outside_home_is_refused(
    installer: Installer, release: Path, outside: Path
) -> None:
    installer.default_prefix.parent.mkdir(parents=True)
    installer.default_prefix.symlink_to(outside, target_is_directory=True)
    before = tree(outside)
    refused(installer.run(release, None), "outside your home directory")
    assert tree(outside) == before


@posix_only
def test_an_explicit_prefix_through_your_own_link_is_your_choice(
    installer: Installer, release: Path, outside: Path
) -> None:
    link = installer.root / "my-link"
    link.symlink_to(outside, target_is_directory=True)
    result = installer.run(release, link)
    assert result.returncode == 0, result.stderr
    (copy,) = (outside / "versions").iterdir()
    assert (copy / "_internal").is_dir()
    assert (outside / "guardtrellis").read_text() == "sentinel\n"


@posix_only
@pytest.mark.skipif(not UNWRITABLE_SYSTEM, reason="needs /proc or a sealed /System")
def test_default_prefix_in_a_system_directory_is_refused(
    installer: Installer, release: Path
) -> None:
    result = installer.run(release, None, XDG_DATA_HOME=UNWRITABLE_SYSTEM)
    refused(result, "resolves into a system directory")


@posix_only
@pytest.mark.skipif(not UNWRITABLE_SYSTEM, reason="needs /proc or a sealed /System")
def test_an_explicit_system_prefix_passes_the_rule_and_fails_only_on_creation(
    installer: Installer, release: Path
) -> None:
    result = installer.run(release, UNWRITABLE_SYSTEM)
    assert result.returncode == 1
    assert "system directory" not in result.stderr


@posix_only
@pytest.mark.parametrize("prefix", ["a/../b", "./x"])
def test_refuses_dot_components(installer: Installer, release: Path, prefix: str) -> None:
    raw = f"{installer.root}/{prefix}"  # a string: pathlib would drop "./" on its own
    refused(installer.run(release, raw), "must not contain . or .. components")


@posix_only
@pytest.mark.skipif(not IS_ROOT, reason="planting a link owned by another user needs root")
@pytest.mark.parametrize("where", ["prefix", "ancestor", "tmpdir"])
def test_refuses_links_owned_by_another_user(
    installer: Installer, release: Path, outside: Path, where: str
) -> None:
    link = installer.root / "foreign"
    link.symlink_to(outside, target_is_directory=True)
    os.lchown(link, NOBODY, NOBODY)
    before = tree(outside)
    env = {}
    prefix = {"prefix": link, "ancestor": link / "gt", "tmpdir": installer.root / "prefix"}[where]
    if where == "tmpdir":
        env["TMPDIR"] = f"{link}/"  # a trailing slash must not hide the link
    refused(installer.run(release, prefix, **env), "owned by another user")
    assert tree(outside) == before


# --- the installers: links inside the archive ----------------------------------------------------


def _release_with_link(directory: Path, name: str, target: str) -> Path:
    """A release whose linux-x64 archive also holds root/<name> -> target."""
    built = build_release(directory, VERSION)
    for t in {"linux-x64", HOST} - {None}:
        assert t is not None
        archive = built.archive(t)
        root = CONFIG.archive_root(VERSION, t)
        unpacked = directory / f".re-{t}"
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(unpacked, filter="data")
        (unpacked / root / name).symlink_to(target)
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(unpacked / root, arcname=root)
        shutil.rmtree(unpacked)
    built.rewrite_sums({p.name: gt_targets.sha256_file(p) for p in built.archives.values()})
    return built.directory


@posix_only
@pytest.mark.parametrize(
    ("name", "target", "message"),
    [
        # Inside the archive, so only the receipt check stands between it and a write
        # through the link onto the binary.
        ("install-receipt.json", "guardtrellis", "already holds install-receipt.json"),
        ("_internal/escape", "../../../outside", "points outside it"),
        ("absolute", "OUTSIDE", "points outside it"),
    ],
    ids=["receipt-link", "relative-escape", "absolute"],
)
def test_refuses_archive_links_that_leave_it(
    installer: Installer, tmp_path: Path, outside: Path, name: str, target: str, message: str
) -> None:
    release = _release_with_link(tmp_path / "rel", name, target.replace("OUTSIDE", str(outside)))
    before = tree(outside)
    prefix = installer.root / "prefix"
    refused(installer.run(release, prefix), message)
    assert tree(outside) == before
    assert list((prefix / "versions").iterdir()) == []


def test_scripts_use_no_predictable_temporary_names() -> None:
    sh = (INSTALL / "install.sh").read_text()
    ps1 = (INSTALL / "install.ps1").read_text()
    assert "$$" not in sh and "$PID" not in ps1
    for line in sh.splitlines():
        if "mktemp" in line and not line.lstrip().startswith("#"):
            assert "XXXXXX" in line, line
    assert "current.next" not in ps1


# --- Windows: junctions (run on Windows CI) ----------------------------------------------


@pytest.mark.skipif(not ON_WINDOWS, reason="junctions are Windows-only")
@pytest.mark.parametrize("where", ["current", "versions"])
def test_windows_refuses_a_junction_it_did_not_make(
    tmp_path: Path, outside: Path, where: str
) -> None:
    from _release import fake_windows_exe

    pwsh = shutil.which("pwsh") or shutil.which("powershell.exe")
    assert pwsh
    exe = tmp_path / "fake.exe"
    fake_windows_exe(exe, VERSION)
    release = build_release(tmp_path / "rel", VERSION, binary={"windows-x64": exe})
    prefix = tmp_path / "prefix"
    prefix.mkdir()
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(prefix / where), str(outside)],
        check=True,
        capture_output=True,
    )
    before = tree(outside)
    command = [pwsh, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    command += ["-File", str(INSTALL / "install.ps1"), "-Version", VERSION]
    command += ["-Offline", str(release.directory), "-SkipAttestation", "-Prefix", str(prefix)]
    command += ["-ArchiveSha256", gt_targets.sha256_file(release.archives["windows-x64"])]
    result = subprocess.run(command, capture_output=True, text=True, timeout=300)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "junction" in result.stderr
    assert tree(outside) == before


# --- the Python writers ---------------------------------------------------------------------------


def test_write_file_and_ensure_dir_never_follow_links(tmp_path: Path, outside: Path) -> None:
    before = tree(outside)
    (tmp_path / "file-link").symlink_to(outside / "guardtrellis")
    with pytest.raises(gt_targets.ReleaseError, match="symbolic link"):
        gt_targets.write_file(tmp_path / "file-link", "x")
    (tmp_path / "dir-link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(gt_targets.ReleaseError, match="not a real directory"):
        gt_targets.write_file(tmp_path / "dir-link" / "new", "x")
    with pytest.raises(gt_targets.ReleaseError, match="symbolic link"):
        gt_targets.ensure_dir(tmp_path / "dir-link")
    with pytest.raises(gt_targets.ReleaseError, match="symbolic link"):
        gt_targets.ensure_dir(tmp_path, "dir-link", "sub")
    assert tree(outside) == before
    path = gt_targets.write_file(tmp_path / "ok", "one", 0o640)
    gt_targets.write_file(path, "two")
    assert path.read_text() == "two" and not path.is_symlink()
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith(".ok.")) == []


@pytest.mark.parametrize(
    ("kind", "where"),
    [
        ("all", "out"),
        ("all", "out/homebrew"),
        ("all", "out/homebrew/guardtrellis.rb"),
        ("all", "out/winget"),
        ("repository", "out/Formula"),
        ("repository", "out/Formula/guardtrellis.rb"),
        ("repository", "out/bucket"),
        ("repository", "out/bucket/guardtrellis.json"),
    ],
)
def test_render_refuses_links_under_its_output(
    tmp_path: Path, outside: Path, kind: str, where: str
) -> None:
    release = build_release(tmp_path / "release", VERSION)
    link = tmp_path / where
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside / "guardtrellis" if where.endswith((".rb", ".json")) else outside)
    before = tree(outside)
    code = render.main(
        [
            kind,
            "--version",
            VERSION,
            "--sha256sums",
            str(release.sums),
            "--out",
            str(tmp_path / "out"),
        ]
    )
    assert code == 1
    assert tree(outside) == before


def test_sbom_refuses_a_link_at_its_output(tmp_path: Path, outside: Path) -> None:
    archive = build_release(tmp_path / "rel", VERSION, ["linux-x64"]).archive("linux-x64")
    out = tmp_path / "sbom.json"
    out.symlink_to(outside / "guardtrellis")
    lock = str(PACKAGING.parent / "sdk" / "uv.lock")
    args = ["--version", VERSION, "--artifact", str(archive), "--out", str(out)]
    code = gt_sbom.main(["python", "--lock", lock, *args])
    assert code == 1
    assert (outside / "guardtrellis").read_text() == "sentinel\n"


@posix_only
@pytest.mark.parametrize("where", ["bin", "package.json", ".vscodeignore", "output", "name"])
def test_vsix_builder_never_writes_through_links(tmp_path: Path, outside: Path, where: str) -> None:
    tool_or_skip("npm", "npm installs the pinned vsce")
    extension = tmp_path / "ext"
    shutil.copytree(FIXTURE, extension)
    manifest = json.loads((extension / "package.json").read_text())
    if where == "bin":
        (extension / "bin").symlink_to(outside, target_is_directory=True)
    elif where == "package.json":
        real = outside / "package.json"
        real.write_text(json.dumps(manifest))
        (extension / "package.json").unlink()
        (extension / "package.json").symlink_to(real)
    elif where == ".vscodeignore":
        del manifest["files"]
        (extension / "package.json").write_text(json.dumps(manifest))
        (outside / "ignore").write_text("*.md\n")
        (extension / ".vscodeignore").symlink_to(outside / "ignore")
    elif where == "name":
        manifest["name"] = "../../escape"
        (extension / "package.json").write_text(json.dumps(manifest))
    out = tmp_path / "out"
    out.mkdir()
    if where == "output":
        (out / f"guardtrellis-fixture-linux-x64-{VERSION}.vsix").symlink_to(
            outside / "guardtrellis"
        )
    folder = tmp_path / "gt"
    (folder / "_internal").mkdir(parents=True)
    (folder / "guardtrellis").write_text("#!/bin/sh\n")
    (folder / "guardtrellis").chmod(0o755)
    before = tree(outside)
    code = bpv.main(
        ["--extension", str(extension), "--binary", f"linux-x64={folder}", "--out", str(out)]
    )
    assert code == 1
    assert tree(outside) == before
    if where == "output":
        assert (out / f"guardtrellis-fixture-linux-x64-{VERSION}.vsix").is_symlink()


def test_vsix_builder_refuses_a_temp_dir_inside_the_extension(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool_or_skip("npm", "npm installs the pinned vsce")
    extension = tmp_path / "ext"
    shutil.copytree(FIXTURE, extension)
    inside = extension / "tmp"
    inside.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(inside))
    folder = tmp_path / "gt"
    folder.mkdir()
    (folder / "guardtrellis").write_text("#!/bin/sh\n")
    (folder / "guardtrellis").chmod(0o755)
    code = bpv.main(
        [
            "--extension",
            str(extension),
            "--binary",
            f"linux-x64={folder}",
            "--out",
            str(tmp_path / "o"),
        ]
    )
    assert code == 1
    assert list(inside.iterdir()) == []


@posix_only
@pytest.mark.parametrize("state", ["link", "not-empty"])
def test_pkg_render_only_needs_a_fresh_real_directory(
    tmp_path: Path, outside: Path, state: str
) -> None:
    release = build_release(tmp_path / "rel", VERSION, ["darwin-arm64"])
    work = tmp_path / "work"
    if state == "link":
        work.symlink_to(outside, target_is_directory=True)
    else:
        work.mkdir()
        (work / "root").symlink_to(outside, target_is_directory=True)
    before = tree(outside)
    code = build_pkg.main(["--version", VERSION, "--target", "darwin-arm64", "--release-dir",
                           str(release.directory), "--render-only", str(work)], env={})  # fmt: skip
    assert code == 1
    assert tree(outside) == before


# --- the .pkg preinstall check --------------------------------------------------------------------

PREINSTALL = PACKAGING / "macos" / "scripts" / "preinstall"


def _preinstall(volume: Path) -> subprocess.CompletedProcess[str]:
    path = os.pathsep.join(SYSTEM_DIRS)
    command = ["/bin/sh", str(PREINSTALL), "pkg", "/", str(volume), "/"]
    return subprocess.run(command, capture_output=True, text=True, env={"PATH": path}, timeout=60)


@posix_only
def test_preinstall_accepts_a_clean_volume_and_its_own_link(tmp_path: Path) -> None:
    volume = tmp_path / "vol"
    assert _preinstall(volume).returncode == 0
    prefix = volume / "usr" / "local" / "guardtrellis"
    (prefix / "versions" / "0.2.9").mkdir(parents=True)
    (prefix / "bin").mkdir()
    (prefix / "bin" / "guardtrellis").symlink_to("../versions/0.2.9/guardtrellis")
    result = _preinstall(volume)
    assert result.returncode == 0, result.stderr


@posix_only
@pytest.mark.parametrize(
    "where",
    [
        "usr/local/guardtrellis",
        "usr/local/guardtrellis/versions",
        "usr/local/guardtrellis/bin",
        "usr/local/guardtrellis/versions/0.3.0",
        "usr/local/guardtrellis/bin/guardtrellis",
        "etc/paths.d/guardtrellis",
    ],
)
def test_preinstall_refuses_planted_links(tmp_path: Path, outside: Path, where: str) -> None:
    volume = tmp_path / "vol"
    link = volume / where
    link.parent.mkdir(parents=True)
    link.symlink_to(outside, target_is_directory=True)
    before = tree(outside)
    result = _preinstall(volume)
    assert result.returncode == 1
    assert "refusing" in result.stderr
    assert tree(outside) == before


@posix_only
@pytest.mark.skipif(not IS_ROOT, reason="planting a link owned by another user needs root")
def test_preinstall_refuses_a_system_parent_link_not_owned_by_root(
    tmp_path: Path, outside: Path
) -> None:
    volume = tmp_path / "vol"
    (volume / "usr").mkdir(parents=True)
    link = volume / "usr" / "local"
    link.symlink_to(outside, target_is_directory=True)
    os.lchown(link, NOBODY, NOBODY)
    result = _preinstall(volume)
    assert result.returncode == 1 and "not owned by root" in result.stderr
