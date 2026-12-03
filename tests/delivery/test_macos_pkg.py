"""packaging/macos/build_pkg.py: rendered payload and distribution.xml, signing hooks (WS1.5).

pkgbuild and productbuild exist only on macOS; here the rendered files and the planned tool
calls are checked, and the build itself is shown to refuse off macOS.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import gt_targets
import pytest
from _release import CONFIG, ON_WINDOWS, PACKAGING, build_release

pytestmark = pytest.mark.skipif(ON_WINDOWS, reason="macOS packages are built and checked on POSIX")

VERSION = "0.3.0"
_spec = importlib.util.spec_from_file_location("build_pkg", PACKAGING / "macos" / "build_pkg.py")
assert _spec and _spec.loader
build_pkg = importlib.util.module_from_spec(_spec)
sys.modules["build_pkg"] = build_pkg
_spec.loader.exec_module(build_pkg)

PKG = CONFIG.section("macos_pkg")
SIGNING = {
    "GT_MACOS_INSTALLER_IDENTITY": "Developer ID Installer: Example (TEAM123456)",
    "GT_NOTARY_KEY_PATH": "/secure/AuthKey_ABC.p8",
    "GT_NOTARY_KEY_ID": "ABC123DEFG",
    "GT_NOTARY_ISSUER": "00000000-1111-2222-3333-444444444444",
}


@pytest.fixture
def release(tmp_path: Path):  # type: ignore[no-untyped-def]
    return build_release(tmp_path / "release", VERSION, ["darwin-arm64", "darwin-x64"])


@pytest.mark.parametrize(("target", "arch"), [("darwin-arm64", "arm64"), ("darwin-x64", "x86_64")])
def test_distribution_xml(target: str, arch: str) -> None:
    spec = build_pkg.spec_for(VERSION, target)
    root = ET.fromstring(build_pkg.render_distribution(spec))
    assert root.tag == "installer-gui-script" and root.get("minSpecVersion") == "2"
    assert root.findtext("title") == f"GuardTrellis {VERSION}"
    options = root.find("options")
    assert options is not None and options.get("hostArchitectures") == arch
    assert options.get("customize") == "never" and options.get("require-scripts") == "false"
    domains = root.find("domains")
    assert domains is not None and domains.get("enable_localSystem") == "true"
    assert domains.get("enable_currentUserHome") == "false"
    os_version = root.find("allowed-os-versions/os-version")
    assert os_version is not None and os_version.get("min") == PKG["minimum_os"]
    refs = root.findall("pkg-ref")
    assert len(refs) == 1
    assert refs[0].get("id") == PKG["identifier"] and refs[0].get("version") == VERSION
    assert refs[0].text == f"{PKG['identifier']}.component.pkg"
    choice_ids = {c.get("id") for c in root.findall("choice")}
    outline = {line.get("choice") for line in root.iter("line")}
    assert outline == choice_ids == {"default", PKG["identifier"]}
    assert spec.product_name == f"guardtrellis-{VERSION}-{target}.pkg"


def test_refuses_non_macos_targets() -> None:
    with pytest.raises(gt_targets.ReleaseError, match="not a macOS target"):
        build_pkg.spec_for(VERSION, "linux-x64")


def test_render_only_lays_out_the_install_sh_layout(release, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    out = tmp_path / "render"
    code = build_pkg.main(
        ["--version", VERSION, "--target", "darwin-arm64", "--release-dir", str(release.directory),
         "--render-only", str(out)],
        env={},
    )  # fmt: skip
    assert code == 0
    root = out / "root"
    prefix = root / PKG["prefix"].lstrip("/")
    exe = prefix / "versions" / VERSION / "guardtrellis"
    assert exe.is_file() and os.access(exe, os.X_OK)
    assert (prefix / "versions" / VERSION / "_internal" / "base_library.zip").is_file()
    link = prefix / "bin" / "guardtrellis"
    assert link.is_symlink() and os.readlink(link) == f"../versions/{VERSION}/guardtrellis"
    assert link.resolve() == exe.resolve()
    assert (root / PKG["paths_d"].lstrip("/")).read_text() == f"{PKG['prefix']}/bin\n"
    files = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if not p.is_dir())
    assert files == [
        "etc/paths.d/guardtrellis",
        "usr/local/guardtrellis/bin/guardtrellis",
        "usr/local/guardtrellis/versions/0.3.0/_internal/base_library.zip",
        "usr/local/guardtrellis/versions/0.3.0/guardtrellis",
        # The build manifest travels with the build, so doctor can check every file.
        "usr/local/guardtrellis/versions/0.3.0/guardtrellis-manifest.json",
    ]
    ET.parse(out / "distribution.xml")


def test_refuses_a_tampered_archive(release, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    archive = release.archive("darwin-x64")
    archive.write_bytes(archive.read_bytes() + b"\0")
    code = build_pkg.main(
        ["--version", VERSION, "--target", "darwin-x64", "--release-dir", str(release.directory),
         "--render-only", str(tmp_path / "r")],
        env={},
    )  # fmt: skip
    assert code == 1
    assert not (tmp_path / "r" / "root").exists()


def test_refuses_an_archive_with_extra_entries(tmp_path: Path) -> None:
    release = build_release(
        tmp_path / "rel", VERSION, ["darwin-arm64"], extra_top_level={"x": b"y"}
    )
    with pytest.raises(gt_targets.ReleaseError, match="must hold only"):
        spec = build_pkg.spec_for(VERSION, "darwin-arm64")
        build_pkg.build_payload(spec, release.archive("darwin-arm64"), tmp_path / "root")


@pytest.mark.skipif(sys.platform == "darwin", reason="the gate is for other systems")
def test_building_is_gated_on_macos(
    release, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:  # type: ignore[no-untyped-def]
    code = build_pkg.main(
        ["--version", VERSION, "--target", "darwin-arm64", "--release-dir", str(release.directory),
         "--out", str(tmp_path / "out")],
        env=SIGNING,
    )  # fmt: skip
    assert code == 1
    assert "needs macOS" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_unsigned_plan_has_no_signing_or_notarising(tmp_path: Path) -> None:
    spec = build_pkg.spec_for(VERSION, "darwin-arm64")
    plan = build_pkg.plan_commands(spec, tmp_path / "w", tmp_path / "out", {})
    assert [c[0] for c in plan] == ["pkgbuild", "productbuild"]
    pkgbuild, productbuild = plan
    assert pkgbuild[pkgbuild.index("--identifier") + 1] == PKG["identifier"]
    assert pkgbuild[pkgbuild.index("--version") + 1] == VERSION
    assert pkgbuild[pkgbuild.index("--install-location") + 1] == "/"
    assert pkgbuild[pkgbuild.index("--ownership") + 1] == "recommended"
    assert "--sign" not in productbuild
    assert productbuild[-1] == str(tmp_path / "out" / f"guardtrellis-{VERSION}-darwin-arm64.pkg")


def test_signed_plan_signs_notarises_staples_and_checks(tmp_path: Path) -> None:
    spec = build_pkg.spec_for(VERSION, "darwin-x64")
    plan = build_pkg.plan_commands(spec, tmp_path / "w", tmp_path / "out", SIGNING)
    product = str(tmp_path / "out" / f"guardtrellis-{VERSION}-darwin-x64.pkg")
    productbuild = plan[1]
    assert productbuild[productbuild.index("--sign") + 1] == SIGNING["GT_MACOS_INSTALLER_IDENTITY"]
    assert "--timestamp" in productbuild
    assert [c[:3] for c in plan[2:]] == [
        ["xcrun", "notarytool", "submit"],
        ["xcrun", "stapler", "staple"],
        ["xcrun", "stapler", "validate"],
        ["pkgutil", "--check-signature", product],
        ["spctl", "--assess", "--type"],
    ]
    notary = plan[2]
    assert notary[notary.index("--key") + 1] == SIGNING["GT_NOTARY_KEY_PATH"]
    assert "--wait" in notary
    described = build_pkg._describe(notary, SIGNING)
    for name in ("GT_NOTARY_KEY_PATH", "GT_NOTARY_KEY_ID", "GT_NOTARY_ISSUER"):
        assert SIGNING[name] not in described
    partial = {k: v for k, v in SIGNING.items() if k != "GT_NOTARY_ISSUER"}
    assert [c[0] for c in build_pkg.plan_commands(spec, tmp_path, tmp_path, partial)] == [
        "pkgbuild",
        "productbuild",
    ]


def test_require_signing_names_what_is_missing_without_values() -> None:
    missing = build_pkg.missing_signing_env({"GT_MACOS_INSTALLER_IDENTITY": "x"})
    assert missing == ["GT_NOTARY_KEY_PATH", "GT_NOTARY_KEY_ID", "GT_NOTARY_ISSUER"]
    assert build_pkg.missing_signing_env(SIGNING) == []


def test_documents_every_signing_variable() -> None:
    doc = build_pkg.__doc__ or ""
    for name in (*build_pkg.SIGNING_ENV, "GT_PKG_REQUIRE_SIGNING"):
        assert name in doc
