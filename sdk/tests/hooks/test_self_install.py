"""``guardtrellis self-install``: a standalone binary (the one bundled in the VS Code
extension) places a verified copy of itself at delivery's stable path, with the layout
install.sh and install.ps1 use: ``<prefix>/versions/<version>.<random>/`` with an
install-receipt.json, and one atomic switch of ``<prefix>/bin/guardtrellis`` (a symbolic
link) or, on Windows, ``<prefix>\\current`` (a directory junction).

Every test writes under tmp_path only; planted links prove nothing is written through a
link the command did not make.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from guardtrellis import __version__, delivery
from guardtrellis.cli import self_install as si
from guardtrellis.cli._hostconfig import Refused

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="symbolic links and modes")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_bundle(root: Path, version: str = __version__, name: str = "guardtrellis") -> Path:
    """A stand-in one-folder build: an executable that answers ``version --json`` and an
    _internal folder, as PyInstaller lays them out."""
    root.mkdir(parents=True)
    exe = root / name
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "if sys.argv[1:] == ['version', '--json']:\n"
        f"    print(json.dumps({{'version': {version!r}, 'protocols': [1]}}))\n",
        encoding="utf-8",
    )
    exe.chmod(0o755)
    (root / "_internal").mkdir()
    (root / "_internal" / "base_library.zip").write_bytes(b"fictional library")
    return exe


def answers(version: str = __version__) -> Any:
    """A version runner that does not start a process: what the copy would report."""

    def run(executable: Path) -> str | None:
        assert executable.is_file()
        return version

    return run


@pytest.fixture
def layout(tmp_path: Path) -> si.Layout:
    return si.Layout(prefix=tmp_path / "data" / "guardtrellis", windows=False)


def place(
    bundle_exe: Path,
    layout: si.Layout,
    *,
    sha256: str | None = None,
    version: str = __version__,
    version_of: Any = None,
    junctions: Any = None,
) -> si.Outcome:
    return si.self_install(
        bundle_exe,
        expected_sha256=sha256 or _digest(bundle_exe),
        version=version,
        target="linux-x64",
        layout=layout,
        version_of=version_of or answers(version),
        junctions=junctions,
    )


def test_a_first_install_copies_writes_a_receipt_and_links_the_stable_path(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    outcome = place(exe, layout)
    assert outcome.status == "installed"
    stable = layout.prefix / "bin" / "guardtrellis"
    assert outcome.stable == stable
    assert stable.is_symlink()
    target = os.readlink(stable)
    assert target.startswith(f"../versions/{__version__}.")
    assert target.endswith("/guardtrellis")
    copy = layout.prefix / "versions" / target.split("/")[2]
    assert len(copy.name) == len(__version__) + 7  # "<version>." and six random characters
    assert (copy / "_internal" / "base_library.zip").read_bytes() == b"fictional library"
    assert _digest(stable) == _digest(exe)
    receipt, problem = delivery.read_receipt(copy)
    assert problem is None and receipt is not None
    assert receipt.tool == "guardtrellis self-install"
    assert receipt.version == __version__
    assert receipt.binary_sha256 == _digest(exe)
    assert receipt.stable_path == str(stable)
    assert receipt.attestation_state == "editor-package"


def test_running_it_again_changes_nothing(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    first = place(exe, layout)
    before = sorted(p.name for p in (layout.prefix / "versions").iterdir())
    link = os.readlink(first.stable)
    again = place(exe, layout)
    assert again.status == "unchanged"
    assert os.readlink(again.stable) == link
    assert sorted(p.name for p in (layout.prefix / "versions").iterdir()) == before


def test_a_binary_that_does_not_match_the_digest_is_refused_and_nothing_is_written(
    tmp_path, layout
):
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused, match="SHA-256"):
        place(exe, layout, sha256="0" * 64)
    assert not layout.prefix.exists()


def test_a_malformed_digest_is_refused(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused, match="SHA-256"):
        place(exe, layout, sha256="not-a-digest")


def test_a_copy_that_reports_another_version_is_removed_and_the_old_one_stays(tmp_path, layout):
    old = make_bundle(tmp_path / "old", version="0.1.0")
    place(old, layout, version="0.1.0", version_of=answers("0.1.0"))
    link = os.readlink(layout.prefix / "bin" / "guardtrellis")
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused, match="version"):
        place(exe, layout, version_of=answers("9.9.9"))
    assert os.readlink(layout.prefix / "bin" / "guardtrellis") == link
    assert [p.name.split(".")[0:3] for p in (layout.prefix / "versions").iterdir()] == [
        ["0", "1", "0"]
    ]


def test_a_failed_switch_keeps_the_old_version_and_removes_the_new_copy(
    tmp_path, layout, monkeypatch
):
    old = make_bundle(tmp_path / "old", version="0.1.0")
    place(old, layout, version="0.1.0", version_of=answers("0.1.0"))
    link = os.readlink(layout.prefix / "bin" / "guardtrellis")

    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(si, "_replace", refuse)
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(OSError):
        place(exe, layout)
    assert os.readlink(layout.prefix / "bin" / "guardtrellis") == link
    assert len(list((layout.prefix / "versions").iterdir())) == 1
    assert [p for p in (layout.prefix / "bin").iterdir() if p.name.startswith(".link")] == []


def test_an_older_installed_version_is_replaced_and_kept_on_disk(tmp_path, layout):
    old = make_bundle(tmp_path / "old", version="0.1.0")
    first = place(old, layout, version="0.1.0", version_of=answers("0.1.0"))
    exe = make_bundle(tmp_path / "bundle")
    outcome = place(exe, layout)
    assert outcome.status == "installed"
    assert outcome.previous_version == "0.1.0"
    assert _digest(first.stable) == _digest(exe)
    assert len(list((layout.prefix / "versions").iterdir())) == 2


def test_a_newer_installed_version_is_kept(tmp_path, layout):
    newer = make_bundle(tmp_path / "newer", version="99.0.0")
    place(newer, layout, version="99.0.0", version_of=answers("99.0.0"))
    exe = make_bundle(tmp_path / "bundle")
    outcome = place(exe, layout)
    assert outcome.status == "kept"
    assert outcome.previous_version == "99.0.0"
    assert _digest(outcome.stable) == _digest(newer)


def test_a_damaged_copy_of_the_same_version_is_replaced(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    first = place(exe, layout)
    damaged = first.stable.resolve()
    damaged.chmod(0o644)
    damaged.write_bytes(b"truncated")
    outcome = place(exe, layout)
    assert outcome.status == "installed"
    assert _digest(outcome.stable) == _digest(exe)
    assert not damaged.exists(), "the damaged copy of the same version is removed"


def test_versions_compare_by_number():
    assert si.newer("0.10.0", "0.9.9")
    assert not si.newer("0.2.1", "0.2.1")
    assert not si.newer("0.2.0", "0.2.1")
    assert not si.newer("garbage", "0.2.1")
    assert si.newer("1.0.0rc1", "0.9.0")


@POSIX_ONLY
def test_modes_are_made_safe_in_the_copy(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    lib = tmp_path / "bundle" / "_internal" / "base_library.zip"
    lib.chmod(0o4777)
    outcome = place(exe, layout)
    copied = outcome.stable.resolve().parent / "_internal" / "base_library.zip"
    mode = stat.S_IMODE(copied.stat().st_mode)
    assert not mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | stat.S_IWGRP | stat.S_IWOTH)


# --- planted links and foreign files: refused, never written through ----------------------


@POSIX_ONLY
def test_a_versions_directory_that_is_a_link_is_refused(tmp_path, layout):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    layout.prefix.mkdir(parents=True)
    (layout.prefix / "versions").symlink_to(elsewhere)
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused, match="link"):
        place(exe, layout)
    assert list(elsewhere.iterdir()) == []


@POSIX_ONLY
def test_a_bin_directory_that_is_a_link_is_refused(tmp_path, layout):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    layout.prefix.mkdir(parents=True)
    (layout.prefix / "bin").symlink_to(elsewhere)
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused, match="link"):
        place(exe, layout)
    assert list(elsewhere.iterdir()) == []


@POSIX_ONLY
@pytest.mark.parametrize("kind", ["foreign-link", "regular-file", "link-to-directory"])
def test_a_stable_path_this_layout_did_not_make_is_refused(tmp_path, layout, kind):
    bin_dir = layout.prefix / "bin"
    bin_dir.mkdir(parents=True)
    stable = bin_dir / "guardtrellis"
    victim = tmp_path / "victim"
    victim.write_bytes(b"not ours")
    if kind == "foreign-link":
        stable.symlink_to(victim)
    elif kind == "regular-file":
        stable.write_bytes(b"someone else's binary")
    else:
        (layout.prefix / "versions" / "x").mkdir(parents=True)
        stable.symlink_to("../versions/x")
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused):
        place(exe, layout)
    assert victim.read_bytes() == b"not ours"
    if kind == "regular-file":
        assert stable.read_bytes() == b"someone else's binary"


@POSIX_ONLY
def test_a_bundle_with_a_link_leading_outside_it_is_refused(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    secret = tmp_path / "outside.txt"
    secret.write_text("outside", encoding="utf-8")
    (tmp_path / "bundle" / "_internal" / "escape").symlink_to(secret)
    with pytest.raises(Refused, match="outside"):
        place(exe, layout)
    assert not (layout.prefix / "bin").exists()


def test_a_bundle_that_already_holds_a_receipt_is_refused(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    (tmp_path / "bundle" / delivery.RECEIPT_NAME).write_text("{}", encoding="utf-8")
    with pytest.raises(Refused, match="receipt"):
        place(exe, layout)


# --- Windows: the same rules through a junction (a fake one off Windows) --------------------


class FakeJunctions:
    """Directory symlinks standing in for junctions, so the Windows logic runs anywhere."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Path, Path]] = []

    def is_junction(self, path: Path) -> bool:
        return path.is_symlink()

    def target(self, path: Path) -> Path | None:
        return Path(os.readlink(path)) if path.is_symlink() else None

    def create(self, path: Path, target: Path) -> None:
        self.calls.append(("create", path, target))
        path.symlink_to(target, target_is_directory=True)

    def retarget(self, path: Path, target: Path) -> None:
        self.calls.append(("retarget", path, target))
        temporary = path.with_name(path.name + ".new")
        temporary.symlink_to(target, target_is_directory=True)
        os.replace(temporary, path)


@POSIX_ONLY
def test_windows_layout_creates_then_retargets_the_current_junction(tmp_path):
    junctions = FakeJunctions()
    layout = si.Layout(prefix=tmp_path / "Programs" / "GuardTrellis", windows=True)
    old = make_bundle(tmp_path / "old", version="0.1.0", name="guardtrellis.exe")
    place(old, layout, version="0.1.0", version_of=answers("0.1.0"), junctions=junctions)
    exe = make_bundle(tmp_path / "bundle", name="guardtrellis.exe")
    outcome = place(exe, layout, junctions=junctions)
    assert outcome.stable == layout.prefix / "current" / "guardtrellis.exe"
    assert [kind for kind, _, _ in junctions.calls] == ["create", "retarget"]
    assert _digest(outcome.stable) == _digest(exe)
    receipt, _ = delivery.read_receipt(outcome.stable.resolve().parent)
    assert receipt is not None and receipt.stable_path == str(outcome.stable)


@POSIX_ONLY
def test_windows_layout_refuses_a_current_junction_pointing_elsewhere(tmp_path):
    junctions = FakeJunctions()
    layout = si.Layout(prefix=tmp_path / "Programs" / "GuardTrellis", windows=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    layout.prefix.mkdir(parents=True)
    (layout.prefix / "current").symlink_to(elsewhere, target_is_directory=True)
    exe = make_bundle(tmp_path / "bundle", name="guardtrellis.exe")
    with pytest.raises(Refused, match="junction"):
        place(exe, layout, junctions=junctions)
    assert junctions.calls == []


@pytest.mark.skipif(sys.platform != "win32", reason="real NTFS junctions")
def test_real_junctions_are_created_and_retargeted(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    (second / "marker").write_text("b", encoding="utf-8")
    ops = si.WindowsJunctions()
    junction = tmp_path / "current"
    ops.create(junction, first)
    assert ops.is_junction(junction) and ops.target(junction) == first
    ops.retarget(junction, second)
    assert ops.target(junction) == second
    assert (junction / "marker").read_text(encoding="utf-8") == "b"


# --- the command ------------------------------------------------------------------------------


def test_default_prefixes_follow_delivery(tmp_path):
    posix = si.default_prefix({"XDG_DATA_HOME": "/data"}, Path("/home/u"), windows=False)
    assert posix == Path("/data/guardtrellis")
    assert si.default_prefix({}, Path("/home/u"), windows=False) == Path(
        "/home/u/.local/share/guardtrellis"
    )
    relative = si.default_prefix({"XDG_DATA_HOME": "data"}, Path("/home/u"), windows=False)
    assert relative == Path("/home/u/.local/share/guardtrellis")
    windows = si.default_prefix({"LOCALAPPDATA": "C:/Users/u/AppData/Local"}, Path("/h"), True)
    assert windows == Path("C:/Users/u/AppData/Local") / "Programs" / "GuardTrellis"


def test_a_python_installation_cannot_self_install(isolate, capsys):
    assert si.main(["--sha256", "0" * 64]) == 1
    assert "standalone" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args", [[], ["--sha256"], ["--sha256", "x", "--prefix", "relative"], ["--frobnicate"]]
)
def test_usage_errors_exit_2(isolate, args, capsys):
    assert si.main(args) == 2
    assert "usage" in capsys.readouterr().err


@POSIX_ONLY
def test_the_command_installs_this_frozen_binary_and_prints_json(
    tmp_path, isolate, monkeypatch, capsys
):
    exe = make_bundle(tmp_path / "bundle")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    prefix = tmp_path / "prefix"
    status = si.main(["--sha256", _digest(exe), "--prefix", str(prefix), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert status == 0
    assert out["status"] == "installed"
    assert out["stable_path"] == str(prefix / "bin" / "guardtrellis")
    assert out["version"] == __version__
    # The copy really runs: its version answer was read from a child process.
    proc = subprocess.run([out["stable_path"], "version", "--json"], capture_output=True)
    assert json.loads(proc.stdout)["version"] == __version__
    assert si.main(["--sha256", _digest(exe), "--prefix", str(prefix), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "unchanged"


@POSIX_ONLY
def test_the_command_refuses_a_wrong_digest_with_exit_1(tmp_path, isolate, monkeypatch, capsys):
    exe = make_bundle(tmp_path / "bundle")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    assert si.main(["--sha256", "f" * 64, "--prefix", str(tmp_path / "prefix")]) == 1
    assert "SHA-256" in capsys.readouterr().err
    assert not (tmp_path / "prefix").exists()
