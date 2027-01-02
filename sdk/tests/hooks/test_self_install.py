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
from guardtrellis._semver import to_semver
from guardtrellis.cli import self_install as si
from guardtrellis.cli._hostconfig import Refused

APP_VERSION = to_semver(__version__)
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="symbolic links and modes")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _through(link: Path) -> Path:
    """The file the POSIX layout's stable link leads to. Windows cannot open a file through
    a relative link written with "/" (EINVAL); it never gets that layout (its own is the
    ``current`` junction), so there the tests of it read the link by hand."""
    return link.parent / os.readlink(link) if sys.platform == "win32" else link


def seal(root: Path, version: str = APP_VERSION) -> str:
    """Write the build manifest as the build does; its SHA-256."""
    manifest = root / delivery.MANIFEST_NAME
    if manifest.exists():
        manifest.unlink()
    raw = delivery.build_manifest(root, version=version, target="linux-x64")
    manifest.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def make_bundle(root: Path, version: str = APP_VERSION, name: str = "guardtrellis") -> Path:
    """A stand-in one-folder build: an executable that answers ``version --json``, an
    _internal folder as PyInstaller lays it out (the package's data among it), and the
    build manifest."""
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
    (root / "_internal" / "guardtrellis").mkdir(parents=True)
    (root / "_internal" / "base_library.zip").write_bytes(b"fictional library")
    (root / "_internal" / "guardtrellis" / "decision-table.json").write_text(
        '{"policies": "fictional"}', encoding="utf-8"
    )
    seal(root, version)
    return exe


def manifest_of(exe: Path) -> str:
    return _digest(exe.parent / delivery.MANIFEST_NAME)


def answers(version: str = APP_VERSION) -> Any:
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
    manifest: str | None = None,
    version: str = APP_VERSION,
    version_of: Any = None,
    junctions: Any = None,
    dry_run: bool = False,
    lock_timeout: float = si.LOCK_TIMEOUT_SECONDS,
) -> si.Outcome:
    return si.self_install(
        bundle_exe,
        expected_manifest=manifest or manifest_of(bundle_exe),
        version=version,
        target="linux-x64",
        layout=layout,
        version_of=version_of or answers(version),
        junctions=junctions,
        dry_run=dry_run,
        lock_timeout=lock_timeout,
    )


def plant_install_sh(layout: si.Layout, version: str, tmp_path: Path) -> Path:
    """What install.sh leaves: a copy with its own receipt, and the stable link to it."""
    copy = layout.prefix / "versions" / f"{version}.Ab12Cd"
    exe = make_bundle(copy, version=version)
    (copy / delivery.RECEIPT_NAME).write_text(
        json.dumps({"tool": "install.sh", "version": version, "source": "download"}),
        encoding="utf-8",
    )
    (layout.prefix / "bin").mkdir(parents=True, exist_ok=True)
    (layout.prefix / "bin" / "guardtrellis").symlink_to(f"../versions/{copy.name}/guardtrellis")
    return exe


def test_a_first_install_copies_writes_a_receipt_and_links_the_stable_path(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    outcome = place(exe, layout)
    assert outcome.status == "installed"
    stable = layout.prefix / "bin" / "guardtrellis"
    assert outcome.stable == stable
    assert stable.is_symlink()
    target = os.readlink(stable)
    assert target.startswith(f"../versions/{APP_VERSION}.")
    assert target.endswith("/guardtrellis")
    copy = layout.prefix / "versions" / target.split("/")[2]
    assert len(copy.name) == len(APP_VERSION) + 7  # "<version>." and six random characters
    assert (copy / "_internal" / "base_library.zip").read_bytes() == b"fictional library"
    assert _digest(_through(stable)) == _digest(exe)
    receipt, problem = delivery.read_receipt(copy)
    assert problem is None and receipt is not None
    assert receipt.tool == "guardtrellis self-install"
    assert receipt.version == APP_VERSION
    assert receipt.binary_sha256 == _digest(exe)
    assert receipt.manifest_sha256 == manifest_of(exe)
    assert receipt.source == "bundled"
    assert receipt.stable_path == str(stable)
    assert receipt.attestation_state == "editor-package"
    assert delivery.verify_build(copy, manifest_of(exe)).version == APP_VERSION


def test_running_it_again_changes_nothing(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    first = place(exe, layout)
    before = sorted(p.name for p in (layout.prefix / "versions").iterdir())
    link = os.readlink(first.stable)
    again = place(exe, layout)
    assert again.status == "unchanged"
    assert os.readlink(again.stable) == link
    assert sorted(p.name for p in (layout.prefix / "versions").iterdir()) == before


def test_a_manifest_that_does_not_match_the_digest_is_refused_and_nothing_is_written(
    tmp_path, layout
):
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused, match="manifest"):
        place(exe, layout, manifest="0" * 64)
    assert not layout.prefix.exists()


def test_a_malformed_digest_is_refused(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    with pytest.raises(Refused, match="SHA-256"):
        place(exe, layout, manifest="not-a-digest")


@pytest.mark.parametrize(
    "path",
    ["_internal/guardtrellis/decision-table.json", "_internal/base_library.zip", "guardtrellis"],
)
def test_a_bundle_whose_files_changed_after_the_build_is_refused(tmp_path, layout, path):
    """Review 2, S1: the digest covers every file of the build, not just the bootloader.
    A decision table edited after the build is refused, and nothing is written."""
    exe = make_bundle(tmp_path / "bundle")
    digest = manifest_of(exe)
    changed = tmp_path / "bundle" / path
    changed.write_bytes(changed.read_bytes() + b" ")
    with pytest.raises(Refused, match="changed: " + path.replace(".", r"\.")):
        place(exe, layout, manifest=digest)
    assert not layout.prefix.exists()


def test_a_file_added_to_the_bundle_is_refused(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    (tmp_path / "bundle" / "_internal" / "sitecustomize.py").write_text("", encoding="utf-8")
    with pytest.raises(Refused, match="not in it"):
        place(exe, layout)
    assert not layout.prefix.exists()


def test_a_copy_that_differs_from_the_bundle_is_refused_and_removed(tmp_path, layout, monkeypatch):
    """The copy is checked file by file too (review 2, K2), not only the bundle."""
    exe = make_bundle(tmp_path / "bundle")
    copytree = si.shutil.copytree

    def copy_badly(source: Any, destination: Any, *args: Any, **kwargs: Any) -> Any:
        result = copytree(source, destination, *args, **kwargs)
        if Path(destination).parent.name == "versions":  # the copy itself, not a subfolder
            table = Path(destination) / "_internal" / "guardtrellis" / "decision-table.json"
            table.write_text("{}", encoding="utf-8")
        return result

    monkeypatch.setattr(si.shutil, "copytree", copy_badly)
    with pytest.raises(Refused, match="copy does not check out"):
        place(exe, layout)
    assert list((layout.prefix / "versions").iterdir()) == []
    assert not (layout.prefix / "bin" / "guardtrellis").exists()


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
    assert _digest(_through(first.stable)) == _digest(exe)
    assert len(list((layout.prefix / "versions").iterdir())) == 2


def test_a_newer_installed_version_is_kept(tmp_path, layout):
    newer = make_bundle(tmp_path / "newer", version="99.0.0")
    place(newer, layout, version="99.0.0", version_of=answers("99.0.0"))
    exe = make_bundle(tmp_path / "bundle")
    outcome = place(exe, layout)
    assert outcome.status == "kept"
    assert outcome.previous_version == "99.0.0"
    # Review 2, N5: the version at the stable path is the one kept, not the bundled one.
    assert outcome.version == "99.0.0" and outcome.bundled_version == APP_VERSION
    assert _digest(_through(outcome.stable)) == _digest(newer)


@pytest.mark.parametrize("damage", ["executable", "decision table"])
def test_a_damaged_copy_of_the_same_version_is_replaced(tmp_path, layout, damage):
    exe = make_bundle(tmp_path / "bundle")
    first = place(exe, layout)
    copy = first.stable.resolve().parent
    damaged = (
        copy / "guardtrellis"
        if damage == "executable"
        else copy / "_internal" / "guardtrellis" / "decision-table.json"
    )
    damaged.chmod(0o644)
    damaged.write_bytes(b"truncated")
    outcome = place(exe, layout)
    assert outcome.status == "installed"
    assert _digest(_through(outcome.stable)) == _digest(exe)
    assert not copy.exists(), "the damaged copy of the same version is removed"


def test_versions_compare_in_pep_440_order():
    assert si.newer("0.10.0", "0.9.9")
    assert not si.newer("0.2.1", "0.2.1")
    assert not si.newer("0.2.0", "0.2.1")
    assert not si.newer("garbage", "0.2.1")
    assert si.newer("1.0.0rc1", "0.9.0")
    # Review 2, N7: pre-releases come before their release, post-releases after it.
    assert not si.newer("0.3.0rc1", "0.3.0")
    assert si.newer("0.3.0", "0.3.0rc1")
    assert si.newer("0.3.0.post1", "0.3.0")
    assert not si.newer("0.3.0", "0.3.0.post1")
    assert si.newer("0.3.0rc2", "0.3.0rc1") and si.newer("0.3.0rc1", "0.3.0b3")
    assert si.newer("0.3.0a1", "0.3.0.dev4") and not si.newer("0.3.0.dev4", "0.3.0a1")
    assert si.newer("0.3.0-rc.2", "0.3.0-rc.1") and not si.newer("0.3", "0.3.0")


def test_only_the_new_and_the_previous_version_stay(tmp_path, layout):
    """Review 2, N3: each update would otherwise add a full copy to versions/."""
    for version in ("0.1.0", "0.1.1", "0.1.2"):
        bundle = make_bundle(tmp_path / version, version=version)
        assert place(bundle, layout, version=version).status == "installed"
    names = sorted(p.name.rsplit(".", 1)[0] for p in (layout.prefix / "versions").iterdir())
    assert names == ["0.1.1", "0.1.2"]


def test_cleanup_never_touches_copies_it_did_not_make(tmp_path, layout):
    old = make_bundle(tmp_path / "old", version="0.1.0")
    place(old, layout, version="0.1.0")
    versions = layout.prefix / "versions"
    # An install.sh copy that is not current, and a copy still being installed (no receipt).
    other = versions / "0.0.9.Zz99Yy"
    make_bundle(other, version="0.0.9")
    (other / delivery.RECEIPT_NAME).write_text('{"tool": "install.sh"}', encoding="utf-8")
    in_progress = versions / "0.1.5.Qq11Ww"
    make_bundle(in_progress, version="0.1.5")
    for version in ("0.1.1", "0.1.2"):
        place(make_bundle(tmp_path / version, version=version), layout, version=version)
    assert other.is_dir() and in_progress.is_dir()


def test_a_cleanup_that_fails_does_not_fail_the_install(tmp_path, layout, monkeypatch):
    """Review 2, N4: after the switch, removal is best effort (Windows: a running copy)."""
    place(make_bundle(tmp_path / "a", version="0.1.0"), layout, version="0.1.0")
    place(make_bundle(tmp_path / "b", version="0.1.1"), layout, version="0.1.1")

    def busy(*_args: Any, **_kwargs: Any) -> None:
        raise PermissionError(13, "in use")

    monkeypatch.setattr(si.shutil, "rmtree", busy)
    outcome = place(make_bundle(tmp_path / "c", version="0.1.2"), layout, version="0.1.2")
    assert outcome.status == "installed"
    assert os.readlink(outcome.stable).startswith("../versions/0.1.2.")


@POSIX_ONLY
def test_modes_are_made_safe_in_the_copy(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    lib = tmp_path / "bundle" / "_internal" / "base_library.zip"
    lib.chmod(0o4777)  # modes are not in the manifest; contents are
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
    seal(tmp_path / "bundle")
    with pytest.raises(Refused, match="outside"):
        place(exe, layout)
    assert not (layout.prefix / "bin").exists()


def test_a_bundle_that_already_holds_a_receipt_is_refused(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    (tmp_path / "bundle" / delivery.RECEIPT_NAME).write_text("{}", encoding="utf-8")
    with pytest.raises(Refused, match="install-receipt"):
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


def test_the_posix_prefix_reads_xdg_data_home_as_posix_does(monkeypatch):
    """On Windows, Python 3.13 and later call "/data" relative (it has no drive), so the
    POSIX layout's prefix fell back to the home folder there: absolute means "/" here."""
    import ntpath

    monkeypatch.setattr(os.path, "isabs", ntpath.isabs)
    posix = si.default_prefix({"XDG_DATA_HOME": "/data"}, Path("/home/u"), windows=False)
    assert posix == Path("/data/guardtrellis")
    relative = si.default_prefix({"XDG_DATA_HOME": "C:data"}, Path("/home/u"), windows=False)
    assert relative == Path("/home/u/.local/share/guardtrellis")


def test_a_python_installation_cannot_self_install(isolate, capsys):
    assert si.main(["--manifest-sha256", "0" * 64]) == 1
    assert "standalone" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--manifest-sha256"],
        ["--manifest-sha256", "x", "--prefix", "relative"],
        ["--frobnicate"],
        ["--sha256", "0" * 64],
        ["--manifest-sha256", "0" * 64, "--dry-run", "--check"],
    ],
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
    digest = manifest_of(exe)
    base = ["--manifest-sha256", digest, "--prefix", str(prefix), "--json"]
    assert si.main([*base, "--check"]) == 0
    checked = json.loads(capsys.readouterr().out)
    assert checked["status"] == "intact" and checked["manifest_sha256"] == digest
    assert si.main([*base, "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "would-install"
    assert not prefix.exists(), "a dry run writes nothing"
    status = si.main(base)
    out = json.loads(capsys.readouterr().out)
    assert status == 0
    assert out["status"] == "installed"
    assert out["stable_path"] == str(prefix / "bin" / "guardtrellis")
    assert out["version"] == out["bundled_version"] == APP_VERSION
    # The copy really runs: its version answer was read from a child process.
    proc = subprocess.run([out["stable_path"], "version", "--json"], capture_output=True)
    assert json.loads(proc.stdout)["version"] == APP_VERSION
    assert si.main(base) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "unchanged"
    assert si.main([*base, "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "unchanged"


@POSIX_ONLY
def test_the_command_refuses_a_wrong_digest_with_exit_1(tmp_path, isolate, monkeypatch, capsys):
    exe = make_bundle(tmp_path / "bundle")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    assert si.main(["--manifest-sha256", "f" * 64, "--prefix", str(tmp_path / "prefix")]) == 1
    assert "manifest" in capsys.readouterr().err
    assert not (tmp_path / "prefix").exists()
    assert si.main(["--manifest-sha256", "f" * 64, "--check"]) == 1


# --- whose stable path it is (integrator decision d) ----------------------------------------


@POSIX_ONLY
@pytest.mark.parametrize("installed", ["0.0.1", APP_VERSION, "99.0.0"])
def test_a_cli_the_user_installed_with_install_sh_is_never_replaced(tmp_path, layout, installed):
    theirs = plant_install_sh(layout, installed, tmp_path)
    before = os.readlink(layout.prefix / "bin" / "guardtrellis")
    exe = make_bundle(tmp_path / "bundle")
    for dry_run in (True, False):
        outcome = place(exe, layout, dry_run=dry_run)
        assert outcome.status == "foreign"
        assert outcome.version == installed and outcome.bundled_version == APP_VERSION
    assert os.readlink(layout.prefix / "bin" / "guardtrellis") == before
    assert sorted(p.name for p in (layout.prefix / "versions").iterdir()) == [theirs.parent.name]


@POSIX_ONLY
def test_a_copy_without_a_receipt_at_the_stable_path_is_not_ours_to_replace(tmp_path, layout):
    theirs = plant_install_sh(layout, "0.0.1", tmp_path)
    (theirs.parent / delivery.RECEIPT_NAME).unlink()
    outcome = place(make_bundle(tmp_path / "bundle"), layout)
    assert outcome.status == "foreign" and outcome.version is None


@POSIX_ONLY
def test_a_stable_path_whose_copy_is_gone_is_repaired(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    first = place(exe, layout)
    si.shutil.rmtree(first.stable.resolve().parent)
    assert not first.stable.exists()
    outcome = place(exe, layout)
    assert outcome.status == "installed" and _digest(outcome.stable) == _digest(exe)


def test_a_dry_run_says_what_would_happen_and_writes_nothing(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    outcome = place(exe, layout, dry_run=True)
    assert outcome.status == "would-install" and not layout.prefix.exists()
    place(make_bundle(tmp_path / "old", version="0.0.1"), layout, version="0.0.1")
    before = sorted(p.name for p in (layout.prefix / "versions").iterdir())
    outcome = place(exe, layout, dry_run=True)
    assert outcome.status == "would-install" and outcome.previous_version == "0.0.1"
    assert sorted(p.name for p in (layout.prefix / "versions").iterdir()) == before


# --- concurrent runs (review 2, S2) ---------------------------------------------------------


@POSIX_ONLY
def test_a_planted_link_in_place_of_the_lock_is_refused(tmp_path, layout):
    victim = tmp_path / "victim"
    victim.write_bytes(b"not ours")
    layout.prefix.mkdir(parents=True)
    (layout.prefix / si.LOCK_NAME).symlink_to(victim)
    with pytest.raises(Refused, match="lock"):
        place(make_bundle(tmp_path / "bundle"), layout)
    assert victim.read_bytes() == b"not ours"
    assert not (layout.prefix / "versions").exists()


def test_a_second_run_waits_for_the_first_and_then_decides_again(tmp_path, layout):
    """Two windows install the same new version at once: the second waits for the lock,
    then finds the first one's copy and leaves it (unchanged), so nothing is removed from
    under the stable path."""
    import threading

    place(make_bundle(tmp_path / "old", version="0.0.1"), layout, version="0.0.1")
    exe = make_bundle(tmp_path / "bundle")
    inside, release = threading.Event(), threading.Event()
    seen: list[str] = []

    def slow(executable: Path) -> str:
        seen.append("first copy checked")
        inside.set()
        assert release.wait(10)
        return APP_VERSION

    results: dict[str, Any] = {}

    def run(name: str, version_of: Any) -> None:
        try:
            results[name] = place(exe, layout, version_of=version_of)
        except BaseException as error:  # reported below
            results[name] = error

    first = threading.Thread(target=run, args=("first", slow))
    first.start()
    assert inside.wait(10)
    second = threading.Thread(target=run, args=("second", answers()))
    second.start()
    second.join(0.5)
    assert second.is_alive(), "the second run waits for the lock"
    release.set()
    first.join(10)
    second.join(10)
    assert results["first"].status == "installed"
    assert results["second"].status == "unchanged"
    assert seen == ["first copy checked"]
    target = os.readlink(layout.prefix / "bin" / "guardtrellis")
    assert (layout.prefix / "bin" / target).resolve().is_file()


def test_a_run_that_cannot_get_the_lock_gives_up_without_writing(tmp_path, layout):
    exe = make_bundle(tmp_path / "bundle")
    layout.prefix.mkdir(parents=True)
    with si.locked(layout):
        with pytest.raises(Refused, match="another self-install"):
            place(exe, layout, lock_timeout=0.2)
    assert not (layout.prefix / "versions").exists()


@POSIX_ONLY
def test_concurrent_processes_leave_one_working_stable_path(tmp_path, layout):
    """The race of review 2 (race.py) in real processes: two install the same new version
    over an older one, each checking its copy slowly. Exactly one installs; the stable path
    always resolves to a complete copy with its receipt."""
    place(make_bundle(tmp_path / "old", version="0.0.1"), layout, version="0.0.1")
    exe = make_bundle(tmp_path / "bundle")
    script = (
        "import sys, time, json\n"
        "from pathlib import Path\n"
        "from guardtrellis.cli import self_install as si\n"
        "def slow(executable):\n"
        "    time.sleep(0.6)\n"
        f"    return {APP_VERSION!r}\n"
        f"layout = si.Layout(Path({str(layout.prefix)!r}), False)\n"
        f"out = si.self_install(Path({str(exe)!r}), expected_manifest={manifest_of(exe)!r},\n"
        f"    version={APP_VERSION!r}, target='linux-x64', layout=layout, version_of=slow)\n"
        "print(out.status)\n"
    )
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    procs = []
    for _ in range(2):
        procs.append(
            subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, env=env)
        )
        import time

        time.sleep(0.2)
    statuses = sorted(proc.communicate(timeout=60)[0].decode().strip() for proc in procs)
    assert statuses == ["installed", "unchanged"]
    stable = layout.prefix / "bin" / "guardtrellis"
    copy = stable.resolve().parent
    assert stable.resolve().is_file()
    receipt, problem = delivery.read_receipt(copy)
    assert problem is None and receipt is not None and receipt.version == APP_VERSION
    delivery.verify_build(copy, manifest_of(exe))


@POSIX_ONLY
def test_an_installer_that_moves_the_stable_path_mid_install_wins(tmp_path, layout):
    """Review 2, K3: install.sh takes no lock. If it switches the stable path while this run
    copies, the switch must not replace it: the run refuses and removes its own copy."""
    place(make_bundle(tmp_path / "old", version="0.0.1"), layout, version="0.0.1")
    exe = make_bundle(tmp_path / "bundle")

    def installer_switches_meanwhile(executable: Path) -> str:
        copy = layout.prefix / "versions" / "0.0.2.Ab12Cd"
        make_bundle(copy, version="0.0.2")
        (copy / delivery.RECEIPT_NAME).write_text('{"tool": "install.sh"}', encoding="utf-8")
        link = layout.prefix / "bin" / ".theirs"
        link.symlink_to(f"../versions/{copy.name}/guardtrellis")
        os.replace(link, layout.prefix / "bin" / "guardtrellis")
        return APP_VERSION

    with pytest.raises(Refused, match="changed while installing"):
        place(exe, layout, version_of=installer_switches_meanwhile)
    assert (
        os.readlink(layout.prefix / "bin" / "guardtrellis")
        == "../versions/0.0.2.Ab12Cd/guardtrellis"
    )
    names = sorted(p.name.rsplit(".", 1)[0] for p in (layout.prefix / "versions").iterdir())
    assert names == ["0.0.1", "0.0.2"], "this run's copy is gone; nobody else's is"


@POSIX_ONLY
def test_a_switch_that_does_not_stick_is_not_reported_as_installed(tmp_path, layout, monkeypatch):
    """Review 2, K1: right after the rename, the stable path must be this run's link."""
    place(make_bundle(tmp_path / "old", version="0.0.1"), layout, version="0.0.1")
    before = os.readlink(layout.prefix / "bin" / "guardtrellis")
    replace = si._replace

    def overwritten(source: Any, destination: Any) -> None:
        replace(source, destination)
        link = Path(destination).with_name(".theirs")
        link.symlink_to(before)
        os.replace(link, destination)

    monkeypatch.setattr(si, "_replace", overwritten)
    with pytest.raises(Refused, match="did not switch"):
        place(make_bundle(tmp_path / "bundle"), layout)
    assert os.readlink(layout.prefix / "bin" / "guardtrellis") == before
    assert [p.name.rsplit(".", 1)[0] for p in (layout.prefix / "versions").iterdir()] == ["0.0.1"]


@POSIX_ONLY
def test_cleanup_never_removes_the_copy_the_stable_path_points_at_now(
    tmp_path, layout, monkeypatch
):
    """Cleanup re-reads the stable path: if another installer pointed it at an older copy
    after the switch, that copy stays."""
    first = place(make_bundle(tmp_path / "a", version="0.1.0"), layout, version="0.1.0")
    oldest = os.readlink(first.stable)
    place(make_bundle(tmp_path / "b", version="0.1.1"), layout, version="0.1.1")
    real = si._clean_up

    def relinked_first(*args: Any) -> None:
        link = layout.prefix / "bin" / ".theirs"
        link.symlink_to(oldest)
        os.replace(link, layout.prefix / "bin" / "guardtrellis")
        real(*args)

    monkeypatch.setattr(si, "_clean_up", relinked_first)
    place(make_bundle(tmp_path / "c", version="0.1.2"), layout, version="0.1.2")
    assert (layout.prefix / "bin" / "guardtrellis").resolve().is_file()
    assert os.readlink(layout.prefix / "bin" / "guardtrellis") == oldest
