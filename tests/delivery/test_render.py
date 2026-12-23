"""packaging/render.py: Homebrew, Scoop and winget manifests and pinned install scripts (WS1.5)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import _schemas
import gt_targets
import pytest
import render
from _release import CONFIG, FakeRelease, build_release
from _sandbox import require_tools, tool_or_skip

VERSION = "0.3.0"
HERE = Path(__file__).resolve().parent


@pytest.fixture
def release(tmp_path: Path):  # type: ignore[no-untyped-def]
    return build_release(tmp_path / "release", VERSION)


@pytest.fixture
def rendered(tmp_path: Path, release):  # type: ignore[no-untyped-def]
    out = tmp_path / "out"
    root = release.add_trusted_root()
    args = ["--sha256sums", str(release.sums), "--trusted-root", str(root), "--out", str(out)]
    assert render.main(["all", "--version", VERSION, *args]) == 0
    return out


def expected_hashes(release) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {name: gt_targets.sha256_file(path) for name, path in release.archives.items()}


def test_renders_every_output(rendered: Path) -> None:
    files = sorted(p.relative_to(rendered).as_posix() for p in rendered.rglob("*") if p.is_file())
    assert files == [
        "arms/claude-code-managed-settings.plugin.json",
        "arms/copilot-setup-steps.yml",
        "homebrew/guardtrellis.rb",
        "install/install.ps1",
        "install/install.sh",
        "scoop/guardtrellis.json",
        f"winget/manifests/g/GuardTrellis/GuardTrellis/{VERSION}/GuardTrellis.GuardTrellis.installer.yaml",
        f"winget/manifests/g/GuardTrellis/GuardTrellis/{VERSION}/GuardTrellis.GuardTrellis.locale.en-US.yaml",
        f"winget/manifests/g/GuardTrellis/GuardTrellis/{VERSION}/GuardTrellis.GuardTrellis.yaml",
    ]
    for path in rendered.rglob("*"):
        if path.is_file():
            assert not render._PLACEHOLDER_RE.search(path.read_text()), (
                f"placeholder left in {path}"
            )


def test_repository_stages_the_same_two_manifests_at_their_discovery_paths(
    rendered: Path, release: FakeRelease, tmp_path: Path
) -> None:
    out = tmp_path / "checkout preview"
    args = ["repository", "--version", VERSION, "--sha256sums", str(release.sums), "--out", str(out)]
    assert render.main(args) == 0
    files = {
        p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()
    }
    assert files == {
        "Formula/guardtrellis.rb": (rendered / "homebrew/guardtrellis.rb").read_bytes(),
        "bucket/guardtrellis.json": (rendered / "scoop/guardtrellis.json").read_bytes(),
    }


@pytest.mark.parametrize("target", ["darwin-arm64", "windows-x64"])
def test_repository_refuses_placeholder_hashes_before_staging(
    release: FakeRelease, tmp_path: Path, target: str
) -> None:
    sums = release.current_sums()
    sums[release.archive(target).name] = "0" * 64
    release.rewrite_sums(sums)
    out = tmp_path / "preview"
    args = ["repository", "--version", VERSION, "--sha256sums", str(release.sums), "--out", str(out)]
    assert render.main(args) == 1
    assert not out.exists()


# --- Homebrew ------------------------------------------------------------------------------------

RUBY_STUB = r"""
require "json"
$seen = {}
class Formula
  @os = nil
  @cpu = nil
  class << self
    attr_reader :fields
    def record(key, value)
      ($seen[[@os, @cpu].compact.join("/")] ||= {})[key] = value
    end
    %w[desc homepage version license].each do |field|
      define_method(field) { |value| ($seen["meta"] ||= {})[field] = value }
    end
    def url(value)
      record("url", value)
    end
    def sha256(value)
      record("sha256", value)
    end
    %w[on_macos on_linux].each do |os|
      define_method(os) { |&block| @os = os; block.call; @os = nil }
    end
    %w[on_arm on_intel].each do |cpu|
      define_method(cpu) { |&block| @cpu = cpu; block.call; @cpu = nil }
    end
    def test(&block)
      ($seen["meta"] ||= {})["test"] = true
    end
  end
end
load ARGV[0]
klass = Object.const_get(ARGV[1])
$seen["meta"]["install"] = klass.instance_methods(false).include?(:install)
puts JSON.generate($seen)
"""


def test_homebrew_formula_pins_each_platform(rendered: Path, release, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    ruby = tool_or_skip("ruby", "the formula is checked by evaluating it with Ruby")
    formula = rendered / "homebrew" / "guardtrellis.rb"
    subprocess.run([ruby, "-c", str(formula)], check=True, capture_output=True)
    stub = tmp_path / "stub.rb"
    stub.write_text(RUBY_STUB)
    result = subprocess.run(
        [ruby, str(stub), str(formula), CONFIG.section("homebrew")["class"]],
        check=True, capture_output=True, text=True,
    )  # fmt: skip
    seen = json.loads(result.stdout)
    meta = seen.pop("meta")
    project = CONFIG.section("project")
    assert meta == {
        "desc": project["description"],
        "homepage": project["homepage"],
        "version": VERSION,
        "license": project["license"],
        "test": True,
        "install": True,
    }
    hashes = expected_hashes(release)
    expected = {}
    for name, target in CONFIG.targets.items():
        if target.is_windows:
            continue
        os_block, cpu_block = target.raw["homebrew"]
        expected[f"{os_block}/{cpu_block}"] = {
            "url": CONFIG.download_url(VERSION, name),
            "sha256": hashes[name],
        }
    assert seen == expected
    assert len(meta["desc"]) < 80 and not meta["desc"].endswith(".")


def test_homebrew_formula_installs_the_one_folder_build(rendered: Path) -> None:
    text = (rendered / "homebrew" / "guardtrellis.rb").read_text()
    assert 'libexec.install Dir["*"]' in text
    assert 'bin.install_symlink libexec/"guardtrellis"' in text
    assert 'JSON.parse(shell_output("#{bin}/guardtrellis version --json"))' in text


# --- Scoop ---------------------------------------------------------------------------------------


def test_scoop_manifest_pins_the_windows_build(rendered: Path, release) -> None:  # type: ignore[no-untyped-def]
    manifest = json.loads((rendered / "scoop" / "guardtrellis.json").read_text())
    assert manifest["version"] == VERSION
    assert manifest["bin"] == "guardtrellis.exe"
    assert manifest["license"] == CONFIG.section("project")["license"]
    assert manifest["architecture"] == {
        "64bit": {
            "url": CONFIG.download_url(VERSION, "windows-x64"),
            "hash": expected_hashes(release)["windows-x64"],
            "extract_dir": CONFIG.archive_root(VERSION, "windows-x64"),
        }
    }


def test_scoop_manifest_matches_the_published_schema(rendered: Path, schema_dir: Path) -> None:
    validator = _schemas.validator("scoop", schema_dir)
    manifest = json.loads((rendered / "scoop" / "guardtrellis.json").read_text())
    errors = sorted(validator.iter_errors(manifest), key=str)
    assert errors == []
    broken = dict(manifest, architecture={"64bit": {"url": 5}})
    assert list(validator.iter_errors(broken)), "the schema check must catch a broken manifest"


# --- winget --------------------------------------------------------------------------------------


def _yaml():  # type: ignore[no-untyped-def]
    try:
        import yaml
    except ImportError:
        if require_tools():
            pytest.fail("GT_REQUIRE_TOOLS=1 but pyyaml is not installed")
        pytest.skip("pyyaml is not installed")
    return yaml


def winget_files(rendered: Path) -> dict[str, dict]:
    yaml = _yaml()
    directory = rendered / "winget" / "manifests" / "g" / "GuardTrellis" / "GuardTrellis" / VERSION
    return {
        "version": yaml.safe_load((directory / "GuardTrellis.GuardTrellis.yaml").read_text()),
        "installer": yaml.safe_load(
            (directory / "GuardTrellis.GuardTrellis.installer.yaml").read_text()
        ),
        "defaultLocale": yaml.safe_load(
            (directory / "GuardTrellis.GuardTrellis.locale.en-US.yaml").read_text()
        ),
    }


def test_winget_manifests_pin_the_windows_build(rendered: Path, release) -> None:  # type: ignore[no-untyped-def]
    files = winget_files(rendered)
    manifest_version = CONFIG.section("winget")["manifest_version"]
    identifier = CONFIG.section("winget")["package_identifier"]
    for kind, doc in files.items():
        assert doc["PackageIdentifier"] == identifier
        assert doc["PackageVersion"] == VERSION
        assert doc["ManifestType"] == kind
        assert doc["ManifestVersion"] == manifest_version
    installer = files["installer"]
    assert installer["InstallerType"] == "zip"
    assert installer["NestedInstallerType"] == "portable"
    (only,) = installer["Installers"]
    assert only["Architecture"] == "x64"
    assert only["InstallerUrl"] == CONFIG.download_url(VERSION, "windows-x64")
    assert only["InstallerSha256"] == expected_hashes(release)["windows-x64"].upper()
    assert only["NestedInstallerFiles"] == [
        {
            "RelativeFilePath": f"guardtrellis-{VERSION}-windows-x64\\guardtrellis.exe",
            "PortableCommandAlias": "guardtrellis",
        }
    ]
    assert files["defaultLocale"]["License"] == "Apache-2.0"
    assert tuple(int(p) for p in manifest_version.split(".")) >= (1, 6, 0)


@pytest.mark.parametrize("kind", ["version", "installer", "defaultLocale"])
def test_winget_manifests_match_the_published_schemas(
    rendered: Path, schema_dir: Path, kind: str
) -> None:
    manifest_version = CONFIG.section("winget")["manifest_version"]
    validator = _schemas.validator(f"winget-{kind}-{manifest_version}", schema_dir)
    doc = winget_files(rendered)[kind]
    assert sorted(validator.iter_errors(doc), key=str) == []
    broken = dict(doc, PackageIdentifier="no dots here")
    assert list(validator.iter_errors(broken)), "the schema check must catch a broken manifest"


# --- install scripts -----------------------------------------------------------------------------


def test_install_scripts_are_pinned_to_the_release(rendered: Path, release) -> None:  # type: ignore[no-untyped-def]
    sums_hash = gt_targets.sha256_file(release.sums)
    sh = (rendered / "install" / "install.sh").read_text()
    ps1 = (rendered / "install" / "install.ps1").read_text()
    assert f"GT_VERSION='{VERSION}' # @rendered version" in sh
    assert f"GT_SHA256SUMS_SHA256='{sums_hash}' # @rendered sha256sums" in sh
    assert f"$GtVersion = '{VERSION}' # @rendered version" in ps1
    assert f"$GtSha256SumsSha256 = '{sums_hash}' # @rendered sha256sums" in ps1
    root_hash = gt_targets.sha256_file(release.directory / "trusted_root.jsonl")
    assert f"GT_TRUSTED_ROOT_SHA256='{root_hash}' # @rendered trusted-root" in sh
    assert f"$GtTrustedRootSha256 = '{root_hash}' # @rendered trusted-root" in ps1
    source = (HERE.parents[1] / "install" / "install.sh").read_text()
    assert len(sh.splitlines()) == len(source.splitlines())
    with pytest.raises(gt_targets.ReleaseError, match="expected one unrendered version line"):
        render.pin_install_script(sh, "install.sh", VERSION, sums_hash, root_hash)


def test_copilot_setup_steps_are_pinned_to_the_release(rendered: Path, release) -> None:  # type: ignore[no-untyped-def]
    """WS2 review 1, S3: the release copy of arms/copilot's setup steps carries the version,
    the rendered install.sh's SHA-256 and SHA256SUMS' SHA-256, and no empty pin."""
    steps = (rendered / "arms" / "copilot-setup-steps.yml").read_text()
    install_sh = gt_targets.sha256_file(rendered / "install" / "install.sh")
    sums = gt_targets.sha256_file(release.sums)
    assert f'      GT_VERSION: "{VERSION}" # @rendered version\n' in steps
    assert f'      GT_INSTALL_SH_SHA256: "{install_sh}" # @rendered install-sh\n' in steps
    assert f'      GT_SHA256SUMS_SHA256: "{sums}" # @rendered sha256sums\n' in steps
    assert render.unrendered_pins(steps) == []
    source = render.SETUP_STEPS.read_text()
    assert len(render.unrendered_pins(source)) == 3
    assert len(steps.splitlines()) == len(source.splitlines())
    with pytest.raises(gt_targets.ReleaseError, match="expected one unrendered version pin"):
        render.pin_setup_steps(steps, VERSION, install_sh, sums)


def test_a_release_copy_with_an_unfilled_pin_is_refused() -> None:
    source = render.SETUP_STEPS.read_text()
    extra = source.replace(
        '      GT_SHA256SUMS_SHA256: "" # @rendered sha256sums\n',
        '      GT_SHA256SUMS_SHA256: "" # @rendered sha256sums\n'
        '      GT_OTHER: "" # @rendered other\n',
    )
    with pytest.raises(gt_targets.ReleaseError, match="a pin is still empty"):
        render.pin_setup_steps(extra, VERSION, "a" * 64, "b" * 64)


def test_the_managed_plugin_snippet_names_the_release_tag(rendered: Path) -> None:
    """WS2 review 1, S4: the managed-plugin snippet fetches the marketplace at the tag of the
    release it ships with, never a hard-coded older tag."""
    path = rendered / "arms" / "claude-code-managed-settings.plugin.json"
    snippet = json.loads(path.read_text())
    source = snippet["extraKnownMarketplaces"]["guardtrellis"]["source"]
    assert source["ref"] == f"v{VERSION}"
    assert '"ref": "v@VERSION@"' in render.MANAGED_PLUGIN.read_text()


def test_install_scripts_are_not_rendered_without_a_trusted_root(tmp_path: Path, release) -> None:  # type: ignore[no-untyped-def]
    out = tmp_path / "out"
    code = render.main(
        ["install", "--version", VERSION, "--sha256sums", str(release.sums), "--out", str(out)]
    )
    assert code == 1
    assert not (out / "install").exists()


# --- refusals ------------------------------------------------------------------------------------


def test_refuses_a_release_missing_an_archive(tmp_path: Path, release) -> None:  # type: ignore[no-untyped-def]
    sums = release.current_sums()
    del sums[release.archive("darwin-x64").name]
    release.rewrite_sums(sums)
    with pytest.raises(
        gt_targets.ReleaseError, match="no entry for guardtrellis-0.3.0-darwin-x64.tar.gz"
    ):
        render.Release(VERSION, release.sums)
    code = render.main(
        [
            "homebrew",
            "--version",
            VERSION,
            "--sha256sums",
            str(release.sums),
            "--out",
            str(tmp_path / "o"),
        ]
    )
    assert code == 1
    assert not (tmp_path / "o").exists()


@pytest.mark.parametrize(
    ("version", "base_url", "message"),
    [("0.3", None, "not a release version"), (VERSION, "http://mirror.example", "must be https")],
)
def test_refuses_bad_inputs(release, version: str, base_url: str | None, message: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(gt_targets.ReleaseError, match=message):
        render.Release(version, release.sums, base_url=base_url)


def test_refuses_unsafe_values_and_leftover_placeholders() -> None:
    with pytest.raises(gt_targets.ReleaseError):
        render._ruby_safe('x" + system("id") + "')
    with pytest.raises(gt_targets.ReleaseError):
        render._fill("@MISSING@", {})
    assert render._yaml_scalar("it's") == "'it''s'"


def test_base_url_mirror_is_used(tmp_path: Path, release) -> None:  # type: ignore[no-untyped-def]
    rel = render.Release(VERSION, release.sums, base_url="https://mirror.example/gt/")
    manifest = render.render_scoop(rel)
    assert (
        manifest["architecture"]["64bit"]["url"]
        == "https://mirror.example/gt/guardtrellis-0.3.0-windows-x64.zip"
    )  # type: ignore[index]
