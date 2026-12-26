"""scripts/release/release_checks.py (WS2.7): each check the release dry run applies to a
finished artifact passes on a good one and reports a planted mistake. Files are made under
``tmp_path`` only."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
from release_fakes import needs

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    path = ROOT / "scripts" / "release" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rc = _load("release_checks")
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- SHA256SUMS ---------------------------------------------------------------------------------


@pytest.fixture
def release(tmp_path) -> Path:
    directory = tmp_path / "assets"
    directory.mkdir()
    for name, data in {"a.tar.gz": b"archive", "a.manifest.json": b"{}", "b.vsix": b"vsix"}.items():
        (directory / name).write_bytes(data)
    entries = {p.name: rc.sha256_file(p) for p in directory.iterdir()}
    (directory / "SHA256SUMS").write_text(rc.format_sums(entries), newline="\n")
    return directory


def test_good_sha256sums_pass(release):
    assert rc.sums_problems(release / "SHA256SUMS", release, required=["a.tar.gz"]) == []


@pytest.mark.parametrize(
    "plant,expected",
    [
        (lambda d, s: s.write_text(s.read_text().replace("  a.", " *a.")), "line"),
        (lambda d, s: s.write_text("".join(reversed(s.read_text().splitlines(True)))), "sorted"),
        (lambda d, s: (d / "a.tar.gz").write_bytes(b"changed"), "wrong hash for a.tar.gz"),
        (lambda d, s: (d / "extra.zip").write_bytes(b"x"), "extra.zip is in the release"),
        (lambda d, s: (d / "b.vsix").unlink(), "lists b.vsix, which is not a file"),
        (lambda d, s: s.write_bytes(s.read_bytes().replace(b"\n", b"\r\n")), "line endings"),
        (lambda d, s: s.write_text(s.read_text() + s.read_text().splitlines(True)[0]), "twice"),
        (lambda d, s: s.write_text(s.read_text().replace("a.tar.gz", "dir/a.tar.gz")), "line"),
    ],
)
def test_a_planted_sha256sums_mistake_is_reported(release, plant, expected):
    plant(release, release / "SHA256SUMS")
    problems = rc.sums_problems(release / "SHA256SUMS", release)
    assert any(expected in p for p in problems), problems


def test_sha256sums_must_list_what_is_required_and_nothing_that_pins_it(release):
    problems = rc.sums_problems(
        release / "SHA256SUMS", release, required=["c.zip"], forbidden=["b.vsix"]
    )
    assert "SHA256SUMS does not list c.zip" in problems
    assert any("lists b.vsix, which is pinned by hash elsewhere" in p for p in problems)


def test_format_sums_refuses_a_name_sha256sum_cannot_list():
    with pytest.raises(ValueError):
        rc.format_sums({"two words": "0" * 64})
    with pytest.raises(ValueError):
        rc.format_sums({"a": "XYZ"})


# --- the build manifest inside an archive -----------------------------------------------------


def _one_folder(base: Path, root_name: str) -> tuple[Path, bytes]:
    delivery = needs("guardtrellis.delivery")

    folder = base / root_name
    (folder / "_internal").mkdir(parents=True)
    exe = folder / "guardtrellis"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    (folder / "_internal" / "lib.so").write_bytes(b"library")
    raw = delivery.build_manifest(folder, version=VERSION, target="linux-x64")
    (folder / delivery.MANIFEST_NAME).write_bytes(raw)
    return folder, raw


def _tar(folder: Path, out: Path) -> Path:
    with tarfile.open(out, "w:gz") as bundle:
        bundle.add(folder, arcname=folder.name)
    return out


def _archive_report(tmp_path: Path, archive: Path, asset: Path | None, root: str):
    delivery = needs("guardtrellis.delivery")

    return rc.archive_problems(
        archive,
        asset,
        root_name=root,
        executable="guardtrellis",
        manifest_name=delivery.MANIFEST_NAME,
        target="linux-x64",
        scratch=tmp_path / "scratch",
        verify_build=delivery.verify_build,
    )


def test_an_archive_matching_its_build_manifest_passes(tmp_path):
    root = f"guardtrellis-{VERSION}-linux-x64"
    folder, raw = _one_folder(tmp_path / "build", root)
    archive = _tar(folder, tmp_path / f"{root}.tar.gz")
    asset = tmp_path / f"{root}.manifest.json"
    asset.write_bytes(raw)
    report = _archive_report(tmp_path, archive, asset, root)
    assert report.problems == [] and report.version == VERSION
    assert report.manifest_sha256 == _sha(raw)


def test_a_file_changed_after_the_manifest_is_reported(tmp_path):
    root = f"guardtrellis-{VERSION}-linux-x64"
    folder, raw = _one_folder(tmp_path / "build", root)
    (folder / "_internal" / "lib.so").write_bytes(b"swapped")
    archive = _tar(folder, tmp_path / "a.tar.gz")
    asset = tmp_path / "m.json"
    asset.write_bytes(raw)
    report = _archive_report(tmp_path, archive, asset, root)
    assert any("does not match its manifest" in p for p in report.problems), report.problems


def test_a_published_manifest_that_differs_and_a_wrong_root_are_reported(tmp_path):
    folder, raw = _one_folder(tmp_path / "build", "wrong-root")
    archive = _tar(folder, tmp_path / "a.tar.gz")
    asset = tmp_path / "m.json"
    asset.write_bytes(raw + b" ")
    report = _archive_report(tmp_path, archive, asset, f"guardtrellis-{VERSION}-linux-x64")
    assert any("root is wrong-root" in p for p in report.problems)
    assert any("differs from the manifest in the archive" in p for p in report.problems)
    report = _archive_report(tmp_path / "again", archive, None, "wrong-root")
    assert any("published copy is missing" in p for p in report.problems)


def test_an_archive_with_a_path_outside_is_refused(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../outside", b"x")
    with pytest.raises(ValueError):
        rc.extract_archive(archive, tmp_path / "x")
    assert not (tmp_path / "outside").exists()


# --- VSIX and Open VSX ----------------------------------------------------------------------------


def _package() -> dict:
    return json.loads((ROOT / "arms" / "vscode" / "package.json").read_text(encoding="utf-8"))


def _vsix(path: Path, package: dict, *, target="linux-x64", version=VERSION, doctype=False) -> Path:
    identity = (
        f'<Identity Language="en-US" Id="{package["name"]}" Version="{version}" '
        f'Publisher="{package["publisher"]}" TargetPlatform="{target}"/>'
    )
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>'
        + ('<!DOCTYPE x [<!ENTITY a "b">]>' if doctype else "")
        + '<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">'
        + f"<Metadata>{identity}<Properties>"
        + '<Property Id="Microsoft.VisualStudio.Code.PreRelease" Value="true"/>'
        + "</Properties></Metadata></PackageManifest>"
    )
    shipped = {
        k: v for k, v in package.items() if k not in ("scripts", "devDependencies", "private")
    }
    shipped["version"] = version
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr("extension.vsixmanifest", manifest)
        bundle.writestr("extension/package.json", json.dumps(shipped))
        bundle.writestr(
            "extension/guardtrellis-binary.json",
            json.dumps({"manifest_sha256": "a" * 64, "version": version}),
        )
        bundle.writestr("extension/bin/guardtrellis/guardtrellis", b"binary")
    return path


@pytest.mark.skipif(not (ROOT / "arms" / "vscode").is_dir(), reason="no VS Code arm")
def test_a_good_vsix_passes_the_marketplace_and_open_vsx_checks(tmp_path):
    info = rc.read_vsix(_vsix(tmp_path / "x.vsix", _package()))
    assert (
        rc.vsix_problems(
            info, version=VERSION, vscode_target="linux-x64", binary_dir="bin/guardtrellis"
        )
        == []
    )
    assert rc.openvsx_problems(info.package, "linux-x64") == []
    assert info.properties["Microsoft.VisualStudio.Code.PreRelease"] == "true"


@pytest.mark.skipif(not (ROOT / "arms" / "vscode").is_dir(), reason="no VS Code arm")
def test_a_vsix_for_another_version_or_target_is_reported(tmp_path):
    info = rc.read_vsix(_vsix(tmp_path / "x.vsix", _package(), target="win32-x64", version="9.9.9"))
    problems = rc.vsix_problems(
        info, version=VERSION, vscode_target="linux-x64", binary_dir="bin/guardtrellis"
    )
    assert any("version" in p for p in problems)
    assert any("TargetPlatform linux-x64" in p for p in problems)
    assert any("guardtrellis-binary.json" in p for p in problems)


@pytest.mark.skipif(not (ROOT / "arms" / "vscode").is_dir(), reason="no VS Code arm")
def test_a_vsix_manifest_with_a_doctype_is_refused(tmp_path):
    with pytest.raises(ValueError):
        rc.read_vsix(_vsix(tmp_path / "x.vsix", _package(), doctype=True))


@pytest.mark.parametrize(
    "change,target,expected",
    [
        ({"publisher": "bad publisher"}, "linux-x64", "invalid namespace"),
        ({"publisher": ""}, "linux-x64", "namespace must not be empty"),
        ({"name": "a/b"}, "linux-x64", "invalid name"),
        ({"version": "latest"}, "linux-x64", "reserved"),
        ({"version": "1.0"}, "linux-x64", "not a semantic version"),
        ({}, "linux-x86", "unsupported target platform"),
        ({"description": "tab\there"}, "linux-x64", "invalid character in description"),
        ({"displayName": "x" * 256}, "linux-x64", "displayName is over 255"),
        ({"keywords": ["ok", "bad​"]}, "linux-x64", "invalid character in keywords"),
        ({"homepage": "https://"}, "linux-x64", "invalid URL in homepage"),
        ({"repository": {"url": "not a url"}}, "linux-x64", "invalid URL in repository"),
        ({"markdown": "html"}, "linux-x64", "markdown"),
        ({"galleryBanner": {"theme": "blue"}}, "linux-x64", "galleryBanner.theme"),
        ({"qna": "nope"}, "linux-x64", "qna"),
    ],
)
def test_open_vsx_rules_report_planted_mistakes(change, target, expected):
    package = {
        "name": "guardtrellis-vscode",
        "publisher": "guardtrellis",
        "version": VERSION,
        "displayName": "GuardTrellis",
        "description": "Checks text ‍ locally.",
        "repository": {"type": "git", "url": "https://github.com/guardtrellis/guardtrellis.git"},
        **change,
    }
    problems = rc.openvsx_problems(package, target)
    assert any(expected in p for p in problems), problems


def test_open_vsx_counts_length_as_java_does():
    package = {"name": "n", "publisher": "p", "version": "1.0.0", "displayName": "\U0001f600" * 128}
    assert any("over 255" in p for p in rc.openvsx_problems(package, "universal"))
    package["displayName"] = "\U0001f600" * 127
    assert rc.openvsx_problems(package, "universal") == []


# --- SBOMs, pins, schemas -----------------------------------------------------------------------


def test_an_sbom_must_name_its_artifact_by_hash_and_version(tmp_path):
    artifact = tmp_path / "a.whl"
    artifact.write_bytes(b"wheel")
    sbom = tmp_path / "a.whl.cdx.json"
    good = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "version": VERSION,
                "hashes": [{"alg": "SHA-256", "content": _sha(b"wheel")}],
            }
        },
    }
    sbom.write_text(json.dumps(good))
    assert rc.sbom_problems(sbom, artifact=artifact, version=VERSION) == []
    artifact.write_bytes(b"another wheel")
    assert any("SHA-256" in p for p in rc.sbom_problems(sbom, artifact=artifact, version=VERSION))
    assert any("version" in p for p in rc.sbom_problems(sbom, artifact=artifact, version="9.9.9"))
    sbom.write_text("{")
    assert rc.sbom_problems(sbom, artifact=artifact, version=VERSION)


def test_pins_must_hold_this_releases_values():
    expected = {"version": VERSION, "sha256sums": "a" * 64}
    good = f"GT_VERSION='{VERSION}' # @rendered version\nX: \"{'a' * 64}\" # @rendered sha256sums\n"
    assert rc.pin_problems(good, expected) == []
    assert rc.rendered_pins(good) == [("version", VERSION), ("sha256sums", "a" * 64)]
    assert "the version pin is empty" in rc.pin_problems(
        "GT_VERSION='' # @rendered version\n", expected
    )
    assert "the version pin is not this release's" in rc.pin_problems(
        "GT_VERSION='0.0.1' # @rendered version\n", expected
    )
    assert "unknown pin 'colour'" in rc.pin_problems("C='red' # @rendered colour\n", expected)
    assert any("placeholder" in p for p in rc.pin_problems('"ref": "v@VERSION@"', expected))
    assert any(
        "not on a quoted pin" in p for p in rc.pin_problems("X=1 # @rendered version\n", expected)
    )


def test_schema_problems_report_errors_and_say_when_jsonschema_is_missing(tmp_path, monkeypatch):
    schema = tmp_path / "s.json"
    schema.write_text(json.dumps({"type": "object", "required": ["name"]}))
    assert rc.schema_problems(schema, {"name": "x"}) == []
    assert rc.schema_problems(schema, {}) == ["(root): 'name' is a required property"]
    monkeypatch.setitem(sys.modules, "jsonschema", None)
    assert rc.schema_problems(schema, {}) is None


# --- listing bundles ----------------------------------------------------------------------------


def _plugin_tree(root: Path) -> Path:
    (root / ".cursor-plugin").mkdir(parents=True)
    (root / "plugin" / ".cursor-plugin").mkdir(parents=True)
    (root / "plugin" / "hooks").mkdir()
    (root / ".cursor-plugin" / "marketplace.json").write_text(
        json.dumps({"plugins": [{"name": "p", "source": "./plugin"}]})
    )
    (root / "plugin" / ".cursor-plugin" / "plugin.json").write_text(
        json.dumps({"name": "p", "hooks": "hooks/hooks.json", "logo": "assets/logo.svg"})
    )
    (root / "plugin" / "hooks" / "hooks.json").write_text("{}")
    return root


def test_bundles_are_deterministic_and_refuse_links(tmp_path):
    root = _plugin_tree(tmp_path / "arm")
    first = rc.bundle_bytes(root, [".cursor-plugin", "plugin"])
    os.utime(root / "plugin" / "hooks" / "hooks.json", (1, 1))
    assert rc.bundle_bytes(root, [".cursor-plugin", "plugin"]) == first
    with zipfile.ZipFile(io.BytesIO(first)) as bundle:
        names = bundle.namelist()
        assert names == sorted(names)
        assert {info.date_time for info in bundle.infolist()} == {rc.ZIP_EPOCH}
    (root / "plugin" / "link").symlink_to(tmp_path)
    with pytest.raises(ValueError, match="symbolic link"):
        rc.bundle_bytes(root, ["plugin"])


def test_marketplace_and_plugin_paths_must_resolve_inside_the_bundle(tmp_path):
    root = _plugin_tree(tmp_path / "arm")
    market = json.loads((root / ".cursor-plugin" / "marketplace.json").read_text())
    plugin = json.loads((root / "plugin" / ".cursor-plugin" / "plugin.json").read_text())
    assert rc.marketplace_problems(root, market, ".cursor-plugin") == []
    assert rc.plugin_path_problems(root / "plugin", plugin) == [
        "the plugin's logo (assets/logo.svg) is not in the bundle"
    ]
    market["plugins"][0]["source"] = "./plugin/../.."
    assert rc.marketplace_problems(root, market, ".cursor-plugin")
    market["plugins"][0] = {"name": "q", "source": "./plugin"}
    assert any("named 'p'" in p for p in rc.marketplace_problems(root, market, ".cursor-plugin"))
    plugin["hooks"] = "../../outside.json"
    assert any("hooks" in p for p in rc.plugin_path_problems(root / "plugin", plugin))


# --- the macOS installer package ----------------------------------------------------------------


@pytest.mark.parametrize("gzip", [False, True])
def test_a_package_naming_this_release_passes(tmp_path, gzip):
    from release_fakes import distribution, make_xar

    pkg = make_xar(
        tmp_path / "a.pkg",
        {"Distribution": distribution("dev.guardtrellis.cli", VERSION, "arm64")},
        gzip=gzip,
    )
    problems, version = rc.pkg_problems(
        pkg, identifier="dev.guardtrellis.cli", version=VERSION, host_architecture="arm64"
    )
    assert problems == [] and version == VERSION


def test_a_package_for_another_cpu_or_component_is_reported(tmp_path):
    from release_fakes import distribution, make_xar

    pkg = make_xar(
        tmp_path / "a.pkg", {"Distribution": distribution("other.id", "0.0.1", "x86_64")}
    )
    problems, version = rc.pkg_problems(
        pkg, identifier="dev.guardtrellis.cli", version=VERSION, host_architecture="arm64"
    )
    assert version is None
    assert any("no versioned pkg-ref" in p for p in problems)
    assert any("arm64 CPU" in p for p in problems)


def test_what_is_not_a_package_is_reported(tmp_path):
    from release_fakes import make_xar

    not_xar = tmp_path / "b.pkg"
    not_xar.write_bytes(b"PK\x03\x04 not a xar")
    problems, _ = rc.pkg_problems(
        not_xar, identifier="x", version=VERSION, host_architecture="arm64"
    )
    assert problems and "not a xar archive" in problems[0]
    empty = make_xar(tmp_path / "c.pkg", {"Bom": b""})
    assert (
        "has no Distribution"
        in rc.pkg_problems(empty, identifier="x", version=VERSION, host_architecture="arm64")[0][0]
    )
    evil = make_xar(tmp_path / "d.pkg", {"Distribution": b'<!DOCTYPE x [<!ENTITY a "b">]><x/>'})
    assert (
        "DOCTYPE"
        in rc.pkg_problems(evil, identifier="x", version=VERSION, host_architecture="arm64")[0][0]
    )


# --- the glibc floor ---------------------------------------------------------------------------


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("little", [True, False])
def test_the_elf_reader_finds_every_glibc_version_needed(tmp_path, wide, little):
    from release_fakes import make_elf

    elf = make_elf(
        tmp_path / "lib.so",
        ["GLIBC_2.2.5", "GLIBC_2.17", "GLIBC_PRIVATE"],
        wide=wide,
        little=little,
    )
    assert rc.elf_glibc_versions(elf) == {(2, 2, 5), (2, 17)}


def test_the_glibc_floor_reports_files_above_it_and_damaged_elf(tmp_path):
    from release_fakes import make_elf

    root = tmp_path / "build"
    (root / "_internal").mkdir(parents=True)
    make_elf(root / "guardtrellis", ["GLIBC_2.17"])
    make_elf(root / "_internal" / "libnew.so", ["GLIBC_2.34"])
    (root / "_internal" / "data.txt").write_text("not ELF")
    problems, newest = rc.glibc_problems(root, (2, 17))
    assert newest == (2, 34)
    assert problems == ["_internal/libnew.so needs GLIBC_2.34, above 2.17"]
    (root / "_internal" / "libnew.so").write_bytes(b"\x7fELF\x02\x01" + bytes(10))
    problems, _ = rc.glibc_problems(root, (2, 17))
    assert problems and "libnew.so" in problems[0]
    assert rc.elf_glibc_versions(root / "_internal" / "data.txt") is None


def test_the_elf_reader_agrees_with_objdump_on_real_binaries(tmp_path):
    """build.py's own glibc_floor (objdump -T) and the reader agree on this machine's
    libraries, where binutils is installed."""
    if shutil.which("objdump") is None:
        pytest.skip("objdump is not installed")
    spec = importlib.util.spec_from_file_location(
        "gt_build_binary", ROOT / "packaging" / "binary" / "build.py"
    )
    build = importlib.util.module_from_spec(spec)
    sys.modules["gt_build_binary"] = build  # dataclasses look their module up
    spec.loader.exec_module(build)
    folder = tmp_path / "bundle"
    folder.mkdir()
    copied = 0
    for candidate in ("/bin/ls", "/usr/bin/env", sys.executable):
        path = Path(candidate).resolve()
        if path.is_file() and path.read_bytes()[:4] == b"\x7fELF":
            shutil.copy2(path, folder / f"{copied}-{path.name}")
            copied += 1
    if not copied:
        pytest.skip("no ELF binary to compare on")
    _, newest = rc.glibc_problems(folder, (99,))
    assert newest == build.glibc_floor(folder)


# --- package managers and pins -------------------------------------------------------------------

URL = "https://github.com/guardtrellis/guardtrellis/releases/download/v{v}/{name}"


def _formula(pairs):
    blocks = "".join(
        f'    on_x do\n      url "{u}"\n      sha256 "{h}"\n    end\n' for u, h in pairs
    )
    return f'class Guardtrellis < Formula\n  homepage "https://github.com/guardtrellis/guardtrellis"\n{blocks}end\n'


def test_package_manager_hashes_pass_when_they_are_the_releases():
    a = URL.format(v=VERSION, name="a.tar.gz")
    b = URL.format(v=VERSION, name="b.tar.gz")
    expected = {a: "a" * 64, b: "b" * 64}
    assert (
        rc.package_hash_problems("homebrew", _formula([(a, "a" * 64), (b, "b" * 64)]), expected)
        == []
    )
    scoop = json.dumps({"architecture": {"64bit": {"url": a, "hash": "a" * 64}}})
    assert rc.package_hash_problems("scoop", scoop, {a: "a" * 64}) == []
    winget = f"Installers:\n- InstallerUrl: '{a}'\n  InstallerSha256: '{'A' * 64}'\n"
    assert rc.package_hash_problems("winget", winget, {a: "a" * 64}) == []


@pytest.mark.parametrize(
    "pairs,expected_problem",
    [
        ([("A", "0" * 64), ("B", "b" * 64)], "all-zero hash"),
        ([("A", "c" * 64), ("B", "b" * 64)], "a hash SHA256SUMS does not give"),
        ([("B", "b" * 64)], "a.tar.gz is not installed"),
        ([("A", "a" * 64), ("B", "b" * 64), ("C", "c" * 64)], "is not an archive of this release"),
        ([("A", ""), ("B", "b" * 64)], "has no hash"),
    ],
)
def test_a_planted_package_manager_mistake_is_reported(pairs, expected_problem):
    urls = {k: URL.format(v=VERSION, name=f"{k.lower()}.tar.gz") for k in "ABC"}
    expected = {urls["A"]: "a" * 64, urls["B"]: "b" * 64}
    text = _formula([(urls[k], h) for k, h in pairs])
    problems = rc.package_hash_problems("homebrew", text, expected)
    assert any(expected_problem in p for p in problems), problems


def test_every_required_pin_must_be_there():
    expected = {"version": VERSION, "sha256sums": "a" * 64, "trusted-root": "b" * 64}
    text = (
        f"GT_VERSION='{VERSION}' # @rendered version\n"
        f"GT_SHA256SUMS_SHA256='{'a' * 64}' # @rendered sha256sums\n"
    )
    problems = rc.pin_problems(text, expected, required=("version", "sha256sums", "trusted-root"))
    assert problems == ["expected one trusted-root pin, found 0"]


def test_sha256sums_may_leave_out_the_files_pinned_elsewhere(release):
    (release / "install.sh").write_text("#!/bin/sh\n")
    sums = release / "SHA256SUMS"
    assert rc.sums_problems(sums, release, unlisted=["install.sh"]) == []
    assert any("install.sh is in the release" in p for p in rc.sums_problems(sums, release))
    listed = rc.sums_problems(sums, release, unlisted=["b.vsix"])
    assert any("lists b.vsix, which is pinned by hash elsewhere" in p for p in listed)


# --- the trusted root ----------------------------------------------------------------------------


def test_a_sigstore_trusted_root_passes_and_anything_else_is_reported(tmp_path):
    root = tmp_path / "trusted_root.jsonl"
    media = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
    root.write_text(
        json.dumps({"mediaType": media}) + "\n" + json.dumps({"mediaType": media}) + "\n"
    )
    assert rc.trusted_root_problems(root) == []
    for content, expected in (
        ("", "empty"),
        ("not json\n", "line 1 is not JSON"),
        (json.dumps({"mediaType": media}) + "\n[]\n", "line 2 is not a Sigstore trusted root"),
        (json.dumps({"mediaType": media, "x": "stand-in"}) + "\n", "stand-in text"),
    ):
        root.write_text(content)
        assert any(expected in p for p in rc.trusted_root_problems(root)), content
