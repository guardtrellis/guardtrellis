"""packaging/vsix/build_platform_vsix.py against a minimal fixture extension (WS1.5).

Runs the real vsce, installed with `npm ci` from packaging/vsix/tools/package-lock.json, so it
needs Node.js and the npm registry once; without npm it skips (GT_REQUIRE_TOOLS=1 fails
instead).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import sys
import zipfile
from pathlib import Path

import _schemas
import gt_targets
import pytest
from _release import CONFIG, ON_WINDOWS, PACKAGING, ROOT, build_release
from _sandbox import tool_or_skip

sys.path.insert(0, str(PACKAGING / "sbom"))
sys.path.insert(0, str(PACKAGING / "vsix"))
import build_platform_vsix as bpv  # noqa: E402
import gt_sbom  # noqa: E402

VERSION = "0.3.0"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "vscode-extension"
BINARY_DIR = CONFIG.section("vsix")["binary_dir"]
pytestmark = pytest.mark.skipif(
    ON_WINDOWS, reason="platform VSIX files are built on Linux or macOS"
)


@pytest.fixture(scope="module")
def npm() -> str:
    return tool_or_skip("npm", "npm installs the pinned vsce")


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory, npm: str):  # type: ignore[no-untyped-def]
    """Every target from a release directory, with SBOMs (one vsce run per target)."""
    base = tmp_path_factory.mktemp("vsix")
    release = build_release(base / "release", VERSION)
    lock = ROOT / "sdk" / "uv.lock"
    for target, archive in release.archives.items():
        doc = gt_sbom.python_sbom(
            lock, archive, VERSION, target=target, python="3.12.8", pyinstaller=True
        )
        gt_sbom.write(doc, archive.with_name(CONFIG.sbom_name(archive.name)))
    out = base / "out"
    code = bpv.main(
        ["--extension", str(FIXTURE), "--release-dir", str(release.directory), "--version", VERSION,
         "--out", str(out), "--sbom", "--pre-release"]
    )  # fmt: skip
    assert code == 0
    return release, out


@pytest.mark.parametrize("target", list(CONFIG.targets))
def test_one_vsix_per_target_with_the_binary_inside(built, target: str) -> None:  # type: ignore[no-untyped-def]
    release, out = built
    t = CONFIG.target(target)
    vsix = out / f"guardtrellis-fixture-{t.vscode_target}-{VERSION}.vsix"
    assert vsix.is_file()
    with zipfile.ZipFile(vsix) as zf:
        manifest = zf.read("extension.vsixmanifest").decode()
        assert f'TargetPlatform="{t.vscode_target}"' in manifest
        assert 'Id="Microsoft.VisualStudio.Code.PreRelease"' in manifest or "PreRelease" in manifest
        entry = zf.getinfo(f"extension/{BINARY_DIR}/{t.executable}")
        if not t.is_windows:
            assert (entry.external_attr >> 16) & stat.S_IXUSR, "the binary must stay executable"
        packaged = zf.read(entry)
        names = zf.namelist()
        assert f"extension/{BINARY_DIR}/_internal/base_library.zip" in names
        assert "extension/extension.js" in names
        assert not any(n.endswith(".vsix") or "/.git/" in n for n in names)
        package_json = json.loads(zf.read("extension/package.json"))
        assert f"{BINARY_DIR}/**" in package_json["files"]
    staging = out.parent / f"check-{target}"
    bpv._one_folder_from_archive(release.archive(target), t, staging)
    root = staging / CONFIG.archive_root(VERSION, target)
    assert packaged == (root / t.executable).read_bytes()


def test_sboms_describe_each_vsix_and_its_binary(built, schema_dir: Path) -> None:  # type: ignore[no-untyped-def]
    _, out = built
    validator = _schemas.cyclonedx_validator(schema_dir)
    for target, t in CONFIG.targets.items():
        vsix = out / f"guardtrellis-fixture-{t.vscode_target}-{VERSION}.vsix"
        doc = json.loads(vsix.with_name(CONFIG.sbom_name(vsix.name)).read_text())
        assert doc["metadata"]["component"]["name"] == "guardtrellis-fixture"
        assert doc["metadata"]["component"]["hashes"][0]["content"] == gt_targets.sha256_file(vsix)
        binary = next(
            c for c in doc["components"] if c["bom-ref"] == f"guardtrellis-binary@{VERSION}"
        )
        assert {"name": "guardtrellis:target", "value": target} in binary["properties"]
        assert any(c["name"] == "jsonschema" for c in binary["components"])
        assert sorted(validator.iter_errors(doc), key=str) == []


def test_an_sbom_build_refuses_a_binary_without_its_own_sbom(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Before anything is built: a VSIX without its CLI inventory must not exit 0."""
    release = build_release(tmp_path / "release", VERSION)
    out = tmp_path / "out"
    args = ["--extension", str(FIXTURE), "--release-dir", str(release.directory)]
    assert bpv.main([*args, "--version", VERSION, "--out", str(out), "--sbom"]) == 1
    assert "--sbom needs the" in capsys.readouterr().err
    assert not list(out.glob("*.vsix"))


@pytest.mark.parametrize(
    "case",
    ["digest", "version", "target", "filename", "ambiguous", "missing-subject", "empty", "format"],
)
def test_check_all_binary_inventories_before_packaging(
    tmp_path: Path, case: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = ["linux-x64", "linux-arm64"]
    release = build_release(tmp_path / "release", VERSION, targets)
    for target in targets:
        archive = release.archive(target)
        doc = gt_sbom.python_sbom(
            ROOT / "sdk/uv.lock", archive, VERSION, target=target, python="3.12.8", pyinstaller=True
        )
        if target == targets[-1]:
            subject = doc["metadata"]["component"]
            if case == "digest":
                subject["hashes"][0]["content"] = "0" * 64
            elif case == "version":
                subject["version"] = "0.2.9"
            elif case in ("target", "filename"):
                key = "guardtrellis:target" if case == "target" else "guardtrellis:artifact"
                prop = next(p for p in subject["properties"] if p["name"] == key)
                prop["value"] = targets[0] if case == "target" else release.archive(targets[0]).name
            elif case == "ambiguous":
                subject["properties"].append({"name": "guardtrellis:target", "value": targets[0]})
            elif case == "missing-subject":
                del doc["metadata"]
            elif case == "empty":
                doc["components"] = []
            else:
                doc["bomFormat"] = "other"
        gt_sbom.write(doc, archive.with_name(CONFIG.sbom_name(archive.name)))
    monkeypatch.setattr(bpv, "install_vsce", lambda *_: pytest.fail("started packaging"))
    out = tmp_path / "out"
    args = ["--extension", str(FIXTURE), "--version", VERSION, "--out", str(out), "--sbom"]
    for target in targets:
        args.extend(["--binary", f"{target}={release.archive(target)}"])
    assert bpv.main(args) == 1
    assert "linux-arm64" in capsys.readouterr().err
    assert not out.exists()


def test_vscodeignore_variant_and_a_one_folder_directory(npm: str, tmp_path: Path) -> None:
    extension = tmp_path / "ext"
    shutil.copytree(FIXTURE, extension)
    manifest = json.loads((extension / "package.json").read_text())
    del manifest["files"]
    (extension / "package.json").write_text(json.dumps(manifest))
    (extension / ".vscodeignore").write_text("bin/**\n*.md\n")
    folder = tmp_path / "guardtrellis"
    (folder / "_internal").mkdir(parents=True)
    exe = folder / "guardtrellis"
    exe.write_text("#!/bin/sh\necho hi\n")
    exe.chmod(0o755)
    (folder / "_internal" / "lib.bin").write_bytes(b"\x00\x01")
    out = tmp_path / "out"
    assert (
        bpv.main(
            ["--extension", str(extension), "--binary", f"linux-arm64={folder}", "--out", str(out)]
        )
        == 0
    )
    (vsix,) = out.glob("*.vsix")
    assert vsix.name == f"guardtrellis-fixture-linux-arm64-{VERSION}.vsix"
    with zipfile.ZipFile(vsix) as zf:
        assert zf.read(f"extension/{BINARY_DIR}/_internal/lib.bin") == b"\x00\x01"
        assert "extension/README.md" not in zf.namelist(), "the extension's own ignores still apply"
    assert (extension / ".vscodeignore").read_text() == "bin/**\n*.md\n", (
        "the source extension is untouched"
    )


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda rel, ext: rel.archive("linux-x64").write_bytes(b"tampered"),
            "does not match SHA256SUMS",
        ),
        (
            lambda rel, ext: (ext / "package.json").write_text(
                (ext / "package.json").read_text().replace('"0.3.0"', '"0.2.9"')
            ),
            "not 0.3.0",
        ),
        (
            lambda rel, ext: (ext / "package.json").write_text(
                (ext / "package.json")
                .read_text()
                .replace('"main"', '"mainx"')
                .replace('"activationEvents"', '"x"')
            ),
            None,
        ),
    ],
    ids=["tampered-archive", "version-mismatch", "vsce-rejects"],
)
def test_refusals_write_nothing(
    npm: str, tmp_path: Path, mutate, message: str | None, capsys
) -> None:  # type: ignore[no-untyped-def]
    release = build_release(tmp_path / "release", VERSION, ["linux-x64"])
    extension = tmp_path / "ext"
    shutil.copytree(FIXTURE, extension)
    mutate(release, extension)
    if message is None:  # make vsce itself fail: no engines field
        manifest = json.loads((extension / "package.json").read_text())
        del manifest["engines"]
        (extension / "package.json").write_text(json.dumps(manifest))
        message = "vsce package --target linux-x64 failed"
    out = tmp_path / "out"
    code = bpv.main(
        ["--extension", str(extension), "--release-dir", str(release.directory),
         "--version", VERSION, "--targets", "linux-x64", "--out", str(out)]
    )  # fmt: skip
    assert code == 1
    assert message in capsys.readouterr().err
    assert not list(out.glob("*.vsix")) if out.exists() else True


def test_staged_pin_must_match_the_selected_archive(
    npm: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release = build_release(tmp_path / "release", VERSION, ["linux-x64"])
    extension = tmp_path / "ext"
    shutil.copytree(FIXTURE, extension)
    package = extension / "package.json"
    manifest = json.loads(package.read_text())
    manifest["files"].append("guardtrellis-binary.json")
    package.write_text(json.dumps(manifest))
    pin = {"version": VERSION, "manifest_sha256": "0" * 64}
    (extension / "guardtrellis-binary.json").write_text(json.dumps(pin))
    out = tmp_path / "out"
    code = bpv.main(
        ["--extension", str(extension), "--release-dir", str(release.directory),
         "--version", VERSION, "--targets", "linux-x64", "--out", str(out)]
    )  # fmt: skip
    assert code == 1
    assert "guardtrellis-binary.json" in capsys.readouterr().err
    assert not out.exists() or not list(out.iterdir())


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "missing-pin",
        "missing-manifest",
        "invalid-json",
        "target",
        "version",
        "pin-version",
    ],
)
def test_editor_pin_checks_the_packaged_manifest(tmp_path: Path, case: str) -> None:
    package = {"name": "guardtrellis-vscode", "version": VERSION}
    build = {
        "target": "linux-arm64" if case == "target" else "linux-x64",
        "version": "0.2.9" if case == "version" else VERSION,
    }
    raw = json.dumps(build).encode()
    pin = {
        "version": "0.2.9" if case == "pin-version" else VERSION,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
    }
    vsix = tmp_path / "editor.vsix"
    with zipfile.ZipFile(vsix, "w") as zf:
        if case != "missing-pin":
            contents = "{" if case == "invalid-json" else json.dumps(pin)
            zf.writestr("extension/guardtrellis-binary.json", contents)
        if case != "missing-manifest":
            zf.writestr(f"extension/{BINARY_DIR}/guardtrellis-manifest.json", raw)
    target = CONFIG.target("linux-x64")
    if case == "valid":
        bpv.check_binary_pin(vsix, package, target, CONFIG)
    else:
        with pytest.raises(gt_targets.ReleaseError, match="guardtrellis-binary.json"):
            bpv.check_binary_pin(vsix, package, target, CONFIG)


def test_one_pin_cannot_be_reused_across_targets(
    npm: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    extension = tmp_path / "ext"
    shutil.copytree(FIXTURE, extension)
    (extension / "guardtrellis-binary.json").write_text("{}")
    out = tmp_path / "out"
    code = bpv.main(
        ["--extension", str(extension), "--out", str(out),
         "--binary", "linux-x64=a", "--binary", "linux-arm64=b"]
    )  # fmt: skip
    assert code == 1
    assert "one target at a time" in capsys.readouterr().err
    assert not out.exists()


def test_check_vsix_catches_a_lost_executable_bit(tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    (folder / "guardtrellis").write_bytes(b"exe")
    vsix = tmp_path / "x.vsix"
    with zipfile.ZipFile(vsix, "w") as zf:
        zf.writestr("extension.vsixmanifest", '<Identity TargetPlatform="linux-x64"/>')
        info = zipfile.ZipInfo(f"extension/{BINARY_DIR}/guardtrellis")
        info.external_attr = (stat.S_IFREG | 0o644) << 16
        zf.writestr(info, b"exe")
    with pytest.raises(gt_targets.ReleaseError, match="lost the executable bit"):
        bpv.check_vsix(vsix, folder, CONFIG.target("linux-x64"), BINARY_DIR)
    with pytest.raises(gt_targets.ReleaseError, match="does not declare TargetPlatform darwin-x64"):
        bpv.check_vsix(vsix, folder, CONFIG.target("darwin-x64"), BINARY_DIR)
    (folder / "extra.so").write_bytes(b"lib")
    with pytest.raises(gt_targets.ReleaseError, match="is missing"):
        bpv.check_vsix(vsix, folder, CONFIG.target("linux-x64"), BINARY_DIR)


@pytest.mark.parametrize("kind", ["file", "directory"])
def test_a_one_folder_build_with_a_link_is_refused(tmp_path: Path, kind: str) -> None:
    # As a framework Python's build has (_internal/Python, Python.framework/Versions/Current):
    # vsce would ship a linked file as a copy and fails on a linked directory (EISDIR).
    folder = tmp_path / "guardtrellis"
    real = folder / "_internal" / "Versions" / "3.12"
    real.mkdir(parents=True)
    (real / "Python").write_bytes(b"lib")
    (folder / "guardtrellis").write_text("#!/bin/sh\n")
    (folder / "guardtrellis").chmod(0o755)
    target = CONFIG.target("darwin-arm64")
    assert bpv.one_folder(folder, target, tmp_path / "s") == folder
    if kind == "file":
        (folder / "_internal" / "Python").symlink_to("Versions/3.12/Python")
    else:
        (folder / "_internal" / "Versions" / "Current").symlink_to("3.12")
    with pytest.raises(gt_targets.ReleaseError, match="symbolic link, which a VSIX cannot carry"):
        bpv.one_folder(folder, target, tmp_path / "s")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--binary", "plan9-x64=/nowhere"], "unknown target"),
        (["--binary", "linux-x64"], "TARGET=PATH"),
        ([], "give --release-dir or at least one --binary"),
        (["--binary", "win32-x64=/a", "--binary", "windows-x64=/b"], "given twice"),
    ],
)
def test_argument_errors(tmp_path: Path, args: list[str], message: str, capsys) -> None:  # type: ignore[no-untyped-def]
    assert bpv.main(["--extension", str(FIXTURE), "--out", str(tmp_path), *args]) == 1
    assert message in capsys.readouterr().err


def test_vscode_and_release_names_both_resolve() -> None:
    assert bpv.resolve_target("win32-x64", CONFIG).name == "windows-x64"
    assert bpv.resolve_target("windows-x64", CONFIG).vscode_target == "win32-x64"
    vsce = ["node", "/tools/node_modules/@vscode/vsce/vsce"]
    command = bpv.vsce_command(vsce, CONFIG.target("darwin-arm64"), Path("o.vsix"), True, True)
    assert command == [*vsce, "package", "--target", "darwin-arm64", "--out", "o.vsix",
                       "--pre-release", "--no-dependencies"]  # fmt: skip


def test_vsce_and_its_whole_dependency_tree_are_pinned() -> None:
    """Review 1: vsce's own dependencies come from a lockfile with integrity hashes."""
    tools = PACKAGING / "vsix" / "tools"
    manifest = json.loads((tools / "package.json").read_text())
    lock = json.loads((tools / "package-lock.json").read_text())
    pinned = CONFIG.section("vsix")["vsce_version"]
    assert manifest["dependencies"] == {"@vscode/vsce": pinned}
    assert lock["packages"][""]["dependencies"] == {"@vscode/vsce": pinned}
    assert lock["packages"]["node_modules/@vscode/vsce"]["version"] == pinned
    for name, entry in lock["packages"].items():
        if not name:
            continue
        assert entry["integrity"].startswith("sha512-"), name
        assert entry["resolved"].startswith("https://registry.npmjs.org/"), name


def test_the_builder_installs_vsce_with_npm_ci_and_never_uses_npx() -> None:
    source = (PACKAGING / "vsix" / "build_platform_vsix.py").read_text()
    assert '"ci"' in source and "--ignore-scripts" in source
    assert "npx" not in source.replace("npx and npm", "")
