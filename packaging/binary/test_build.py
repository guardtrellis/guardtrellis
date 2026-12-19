"""packaging/binary/build.py without PyInstaller: names from targets.toml, deterministic
archives, the glibc check and refusing to write through links. Everything is written
under ``tmp_path``.

    python -m pytest -q packaging/binary
"""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
VERSION = (HERE.parents[1] / "VERSION").read_text("utf-8").strip()
spec = importlib.util.spec_from_file_location("gt_binary_build", HERE / "build.py")
assert spec is not None and spec.loader is not None
build = importlib.util.module_from_spec(spec)
sys.modules["gt_binary_build"] = build
spec.loader.exec_module(build)

# The shape of packaging/targets.toml (WS1.5), schema 1, reduced to what build.py reads.
TARGETS = """
schema = 1

[archive]
name = "guardtrellis-{version}-{target}{ext}"
root = "guardtrellis-{version}-{target}"
manifest = "guardtrellis-manifest.json"
manifest_asset = "guardtrellis-{version}-{target}.manifest.json"

[targets.linux-x64]
os = "linux"
arch = "x64"
ext = ".tar.gz"
executable = "guardtrellis"

[targets.windows-x64]
os = "windows"
arch = "x64"
ext = ".zip"
executable = "guardtrellis.exe"

[targets.bad]
os = "linux"
arch = "x64"
ext = ".tar.gz"
executable = "guardtrellis"
"""


@pytest.fixture
def targets(tmp_path: Path) -> Path:
    path = tmp_path / "targets.toml"
    path.write_text(TARGETS, encoding="utf-8")
    return path


def _onedir(root: Path, executable: str = "guardtrellis") -> Path:
    folder = root / "guardtrellis"
    (folder / "_internal" / "guardtrellis").mkdir(parents=True)
    (folder / executable).write_bytes(b"\x7fELF fake")
    os.chmod(folder / executable, 0o755)
    (folder / "_internal" / "guardtrellis" / "decision-table.json").write_text("{}")
    (folder / "_internal" / "libpython.so").write_bytes(b"lib")
    return folder


def test_names_come_from_targets_toml(targets):
    target = build.load_target("linux-x64", "0.3.0", targets)
    assert target.archive == "guardtrellis-0.3.0-linux-x64.tar.gz"
    assert target.root == "guardtrellis-0.3.0-linux-x64"
    assert build.load_target("windows-x64", "0.3.0-rc.1", targets).archive.endswith(".zip")


@pytest.mark.parametrize("version", ["0.3", "../0.3.0", "0.3.0/x", "v0.3.0", "0.3.0 "])
def test_versions_that_could_escape_a_file_name_are_refused(targets, version):
    with pytest.raises(build.BuildError, match="not a release version"):
        build.load_target("linux-x64", version, targets)


def test_unknown_misnamed_or_missing_targets_are_refused(targets, tmp_path):
    with pytest.raises(build.BuildError, match="unknown target"):
        build.load_target("plan9-x64", "0.3.0", targets)
    with pytest.raises(build.BuildError, match="<os>-<arch>"):
        build.load_target("bad", "0.3.0", targets)
    with pytest.raises(build.BuildError, match="WS1.5"):
        build.load_target("linux-x64", "0.3.0", tmp_path / "absent.toml")


def test_the_tar_archive_is_deterministic_and_keeps_the_executable_bit(targets, tmp_path):
    folder = _onedir(tmp_path / "a")
    target = build.load_target("linux-x64", "0.3.0", targets)
    first = build.archive(folder, target, tmp_path / "out1").read_bytes()
    os.utime(folder / "guardtrellis", (1, 1))  # times do not leak into the archive
    second = build.archive(folder, target, tmp_path / "out2").read_bytes()
    assert first == second
    with tarfile.open(fileobj=io.BytesIO(first), mode="r:gz") as bundle:
        members = {m.name: m for m in bundle.getmembers()}
    root = "guardtrellis-0.3.0-linux-x64"
    assert sorted(members) == [
        root,
        f"{root}/_internal",
        f"{root}/_internal/guardtrellis",
        f"{root}/_internal/guardtrellis/decision-table.json",
        f"{root}/_internal/libpython.so",
        f"{root}/guardtrellis",
    ]
    assert members[f"{root}/guardtrellis"].mode == 0o755
    assert members[f"{root}/_internal/libpython.so"].mode == 0o644
    assert {(m.uid, m.gid, m.uname, m.mtime) for m in members.values()} == {
        (0, 0, "", build.DEFAULT_EPOCH)
    }


def test_the_zip_archive_holds_one_root_directory(targets, tmp_path):
    folder = _onedir(tmp_path / "w", "guardtrellis.exe")
    target = build.load_target("windows-x64", "0.3.0", targets)
    out = build.archive(folder, target, tmp_path / "out")
    with zipfile.ZipFile(out) as bundle:
        names = bundle.namelist()
    assert names[-1] == "guardtrellis-0.3.0-windows-x64/guardtrellis.exe"
    assert {name.split("/")[0] for name in names} == {"guardtrellis-0.3.0-windows-x64"}


def test_an_archive_without_the_executable_is_refused(targets, tmp_path):
    folder = _onedir(tmp_path / "a")
    (folder / "guardtrellis").unlink()
    with pytest.raises(build.BuildError, match="has no guardtrellis"):
        build.archive(folder, build.load_target("linux-x64", "0.3.0", targets), tmp_path / "o")


def test_a_planted_link_in_place_of_the_archive_is_refused_and_left_alone(targets, tmp_path):
    folder = _onedir(tmp_path / "a")
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    (out / "guardtrellis-0.3.0-linux-x64.tar.gz").symlink_to(victim)
    with pytest.raises(build.BuildError, match="link"):
        build.archive(folder, build.load_target("linux-x64", "0.3.0", targets), out)
    assert victim.read_text() == "keep me"
    assert sorted(p.name for p in out.iterdir()) == ["guardtrellis-0.3.0-linux-x64.tar.gz"]


def test_a_planted_link_as_the_output_directory_is_refused(targets, tmp_path):
    folder = _onedir(tmp_path / "a")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "out").symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(build.BuildError, match="symbolic link"):
        build.archive(folder, build.load_target("linux-x64", "0.3.0", targets), tmp_path / "out")
    assert list(elsewhere.iterdir()) == []


def test_cross_building_is_refused(targets, capsys):
    other = "windows-x64" if build.host_target() != "windows-x64" else "linux-x64"
    assert build.main(["--target", other, "--targets", str(targets), "--skip-build"]) == 1
    assert "no cross-compiling" in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("objdump") is None, reason="needs binutils' objdump")
def test_the_glibc_floor_reads_every_elf_file(tmp_path):
    folder = tmp_path / "bundle"
    folder.mkdir()
    shutil.copy(sys.executable, folder / "python")  # a real ELF on Linux
    (folder / "notes.txt").write_text("GLIBC_9.99 is only text here")
    floor = build.glibc_floor(folder)
    if sys.platform.startswith("linux"):
        assert (2, 2) <= floor < (9, 99)
    else:
        assert floor == (0,)


@pytest.mark.skipif(shutil.which("objdump") is None, reason="needs binutils' objdump")
def test_an_elf_file_objdump_cannot_read_fails_the_glibc_floor(tmp_path):
    """Review nit 3: a file objdump fails on was counted as needing no glibc at all."""
    folder = tmp_path / "bundle"
    folder.mkdir()
    (folder / "damaged.so").write_bytes(b"\x7fELF" + b"\x00" * 12)
    with pytest.raises(build.BuildError, match="damaged.so"):
        build.glibc_floor(folder)


def test_a_bundle_needing_a_newer_glibc_fails_the_build(targets, tmp_path, monkeypatch, capsys):
    if build.host_target() != "linux-x64":
        pytest.skip("the glibc check is for Linux targets")
    dist = tmp_path / "dist"
    _onedir(dist)
    monkeypatch.setattr(build, "glibc_floor", lambda folder: (2, 35))
    argv = ["--target", "linux-x64", "--targets", str(targets), "--dist", str(dist)]
    assert build.main([*argv, "--skip-build", "--no-smoke", "--max-glibc", "2.17"]) == 1
    assert "newer than 2.17" in capsys.readouterr().err
    assert not (dist / f"guardtrellis-{VERSION}-linux-x64.tar.gz").exists()
    assert build.main([*argv, "--skip-build", "--no-smoke", "--max-glibc", "2.35"]) == 0


def test_the_build_writes_its_manifest_inside_the_folder_and_beside_the_archive(
    targets, tmp_path, capsys
):
    """Every file of the one-folder build is in guardtrellis-manifest.json (the SDK's
    delivery.build_manifest), which the archive carries and the release publishes."""
    import hashlib

    from guardtrellis import delivery

    dist = tmp_path / "dist"
    folder = _onedir(dist)
    argv = ["--target", build.host_target(), "--targets", str(targets), "--dist", str(dist)]
    if build.host_target() not in ("linux-x64", "windows-x64"):
        pytest.skip("the reduced targets table lists linux-x64 and windows-x64")
    assert build.main([*argv, "--skip-build", "--no-smoke"]) == 0
    inside = folder / "guardtrellis-manifest.json"
    target = build.load_target(build.host_target(), VERSION, targets)
    beside = dist / target.manifest_asset
    assert inside.read_bytes() == beside.read_bytes()
    digest = hashlib.sha256(inside.read_bytes()).hexdigest()
    assert f"manifest sha256 {digest}" in capsys.readouterr().out
    manifest = delivery.verify_build(folder, digest)
    assert "_internal/guardtrellis/decision-table.json" in manifest.files
    if target.ext == ".tar.gz":
        with tarfile.open(dist / target.archive) as bundle:
            names = bundle.getnames()
    else:
        with zipfile.ZipFile(dist / target.archive) as bundle:
            names = bundle.namelist()
    assert f"{target.root}/guardtrellis-manifest.json" in names
    # Building again from the same folder gives the same manifest.
    assert build.main([*argv, "--skip-build", "--no-smoke"]) == 0
    assert hashlib.sha256(inside.read_bytes()).hexdigest() == digest


def test_a_file_that_changes_after_the_manifest_fails_the_build(
    targets, tmp_path, monkeypatch, capsys
):
    if build.host_target() not in ("linux-x64", "windows-x64"):
        pytest.skip("the reduced targets table lists linux-x64 and windows-x64")
    dist = tmp_path / "dist"
    folder = _onedir(dist)

    def tamper(binary, report):
        (folder / "_internal" / "guardtrellis" / "decision-table.json").write_text('{"x": 1}')

    monkeypatch.setattr(build, "smoke", tamper)
    argv = ["--target", build.host_target(), "--targets", str(targets), "--dist", str(dist)]
    assert build.main([*argv, "--skip-build"]) == 1
    assert "decision-table.json" in capsys.readouterr().err
    target = build.load_target(build.host_target(), VERSION, targets)
    assert not (dist / target.archive).exists()
