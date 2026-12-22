"""Hooks name the stable path an install recorded, not the versioned copy behind it.

A standalone binary started through ``<prefix>/bin/guardtrellis`` (install.sh, or
``self-install`` for the VS Code extension) may see ``sys.executable`` as the resolved copy
under ``versions/``. ``binary_argv`` then reads the copy's install-receipt.json and names its
``stable_path`` when that path still leads to this very binary, so ``install`` writes hooks
that survive the next upgrade.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from guardtrellis.cli import _hostconfig as hc

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="symbolic links")


def installed(tmp_path: Path, stable_path: str | None = None) -> tuple[Path, Path]:
    copy = tmp_path / "prefix" / "versions" / "0.2.1.abc123"
    copy.mkdir(parents=True)
    exe = copy / "guardtrellis"
    exe.write_bytes(b"fictional binary")
    exe.chmod(0o755)
    stable = tmp_path / "prefix" / "bin" / "guardtrellis"
    stable.parent.mkdir()
    stable.symlink_to("../versions/0.2.1.abc123/guardtrellis")
    receipt = {"schema": 1, "stable_path": str(stable) if stable_path is None else stable_path}
    (copy / "install-receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
    return exe, stable


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch):
    def run_as(executable: Path) -> None:
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(executable))

    return run_as


def test_the_resolved_copy_names_the_recorded_stable_path(tmp_path, frozen):
    exe, stable = installed(tmp_path)
    frozen(exe)
    assert hc.binary_argv() == [str(stable)]


def test_started_through_the_stable_path_it_stays_the_stable_path(tmp_path, frozen):
    _exe, stable = installed(tmp_path)
    frozen(stable)
    assert hc.binary_argv() == [str(stable)]


def test_homebrew_hooks_keep_the_link_across_upgrades(tmp_path, frozen):
    prefix = tmp_path.resolve() / "brew prefix"
    stable = prefix / "bin" / "guardtrellis"
    stable.parent.mkdir(parents=True)
    for version in ("0.3.0", "0.3.1"):
        keg = prefix / "Cellar" / "guardtrellis" / version
        exe = keg / "libexec" / "guardtrellis"
        exe.parent.mkdir(parents=True)
        exe.write_text(version)
        (keg / "bin").mkdir()
        (keg / "bin" / "guardtrellis").symlink_to("../libexec/guardtrellis")
        frozen(exe)  # PyInstaller reports the resolved executable.
        assert hc.binary_argv() == [str(exe)]  # Unlinked, or another keg is current.
        stable.unlink(missing_ok=True)
        stable.symlink_to(os.path.relpath(keg / "bin" / "guardtrellis", stable.parent))
        assert hc.binary_argv() == [str(stable)]


def test_a_matching_link_outside_the_homebrew_layout_is_ignored(tmp_path, frozen):
    prefix = tmp_path.resolve()
    exe = prefix / "releases" / "guardtrellis" / "0.3.0" / "libexec" / "guardtrellis"
    exe.parent.mkdir(parents=True)
    exe.write_text("fictional binary")
    stable = prefix / "bin" / "guardtrellis"
    stable.parent.mkdir()
    stable.symlink_to(exe)
    frozen(exe)
    assert hc.binary_argv() == [str(exe)]


def test_a_stable_path_that_leads_elsewhere_is_not_used(tmp_path, frozen):
    other = tmp_path / "other"
    other.write_bytes(b"x")
    exe, _stable = installed(tmp_path, stable_path=str(other))
    frozen(exe)
    assert hc.binary_argv() == [str(exe)]


@pytest.mark.parametrize(
    "receipt", [None, "not json", '{"stable_path": 3}', '{"stable_path": "rel"}']
)
def test_without_a_usable_receipt_the_binary_names_itself(tmp_path, frozen, receipt):
    exe, _stable = installed(tmp_path)
    if receipt is None:
        os.unlink(exe.parent / "install-receipt.json")
    else:
        (exe.parent / "install-receipt.json").write_text(receipt, encoding="utf-8")
    frozen(exe)
    assert hc.binary_argv() == [str(exe)]


def test_a_self_install_switch_leaves_the_hook_file_and_its_receipt_digest_as_they_were(
    tmp_path, frozen, isolate
):
    # The VS Code extension's path: hooks written by the stable binary, then an extension
    # update switches the stable path to a new copy. The hook file must not change, its
    # receipt digest must still match, doctor must not call the binary moved, and upgrade
    # must leave the file byte-identical.
    import hashlib

    from guardtrellis import __version__, delivery
    from guardtrellis.cli import doctor
    from guardtrellis.cli import install as ins
    from guardtrellis.cli import self_install as si
    from guardtrellis.cli._hostconfig import Locations

    def bundle(name: str, version: str) -> Path:
        root = tmp_path / name
        root.mkdir()
        exe = root / "guardtrellis"
        exe.write_text(f"#!{sys.executable}\nprint({version!r})\n", encoding="utf-8")
        exe.chmod(0o755)
        raw = delivery.build_manifest(root, version=version, target="linux-x64")
        (root / delivery.MANIFEST_NAME).write_bytes(raw)
        return exe

    def place(exe: Path, version: str) -> si.Outcome:
        manifest = exe.parent / delivery.MANIFEST_NAME
        return si.self_install(
            exe,
            expected_manifest=hashlib.sha256(manifest.read_bytes()).hexdigest(),
            version=version,
            target="linux-x64",
            layout=layout,
            version_of=lambda _copy: version,
        )

    layout = si.Layout(prefix=tmp_path / "data" / "guardtrellis", windows=False)
    first = place(bundle("old", "0.1.0"), "0.1.0")
    frozen(first.stable.resolve())
    stable = hc.binary_argv()
    assert stable == [str(first.stable)]
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    loc = Locations(Path(isolate["HOME"]), project, "linux", tmp_path / "root")
    state = tmp_path / "state"
    ins.install("copilot", "user", loc=loc, state=state, binary=stable, out=lambda _: None,
                policy="agent-default")  # fmt: skip
    target = hc.targets("copilot", "user", loc)[0]
    text = target.path.read_text(encoding="utf-8")
    digest = ins.read_receipt(state, target)["entries_sha256"]

    second = place(bundle("new", __version__), __version__)
    assert second.status == "installed" and second.stable == first.stable
    frozen(second.stable.resolve())
    assert hc.binary_argv() == stable
    assert target.path.read_text(encoding="utf-8") == text
    assert ins.entries_digest(text, "copilot") == digest
    found = {c.name: c for c in doctor._host_checks("copilot", loc, True, lambda _: None, state)}
    assert "copilot entries" not in found and "copilot binary path" not in found
    assert "copilot binary" not in found
    ins.upgrade(["copilot"], loc=loc, state=state, binary=hc.binary_argv(), out=lambda _: None)
    assert target.path.read_text(encoding="utf-8") == text
