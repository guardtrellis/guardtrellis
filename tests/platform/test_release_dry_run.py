"""scripts/release/dry_run.py (WS2.7): a validator that cannot run is "not run", never
"passed"; a failed validator or a version mismatch fails the run; the manifest lists every
artifact a release publishes; --release accepts nothing less than everything; no tool is
given a token or asked to publish. Everything is written under ``tmp_path``: the dry run's
own tools get their HOME, XDG directories and TMPDIR inside its --out."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / "scripts" / "release"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, RELEASE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


dr = _load("dry_run")
gt_targets = dr.gt_targets
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
ALL_BUT_RENDER = ["--skip", "pypi", "--skip", "binary", "--skip", "vsix", "--skip", "arms"]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for name, path in {
        "HOME": home,
        "XDG_CONFIG_HOME": home / ".config",
        "XDG_STATE_HOME": home / ".local" / "state",
        "XDG_DATA_HOME": home / ".local" / "share",
        "XDG_CACHE_HOME": home / ".cache",
        "TMPDIR": tmp_path / "tmp",
    }.items():
        path.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(name, str(path))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


def run(out: Path, *args: str, root: Path = ROOT) -> tuple[int, dict]:
    code = dr.main(["--out", str(out), "--root", str(root), *args])
    manifest_path = out / dr.MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
    return code, manifest


def by_name(manifest: dict) -> dict[str, dict]:
    return {item["artifact"]: item for item in manifest["artifacts"]}


def validator(item: dict, name: str) -> dict:
    found = [v for v in item["validators"] if v["validator"] == name]
    assert len(found) == 1, (item["artifact"], name, item["validators"])
    return found[0]


def hide(monkeypatch, tools=(), modules=()):
    """Take tools (by command name) and Python modules away from the dry run."""
    real_which, real_has = dr.Tools.which, dr.Tools.has_module
    monkeypatch.setattr(
        dr.Tools, "which", lambda self, name: None if name in tools else real_which(self, name)
    )
    monkeypatch.setattr(
        dr.Tools,
        "has_module",
        lambda self, python, module: False if module in modules else real_has(self, python, module),
    )


# --- a repository with agent arms, small enough to dry-run in a test --------------------------


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def arms_root(tmp_path: Path, *, cursor_version: str = VERSION) -> Path:
    """A repository holding what the arms stage reads: VERSION, packaging/, the version
    check, a Claude Code and a Cursor arm, and the host schemas they are checked against."""
    root = tmp_path / "repo"
    shutil.copytree(
        ROOT / "packaging", root / "packaging", ignore=shutil.ignore_patterns("__pycache__")
    )
    (root / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts" / "check_version.py", root / "scripts" / "check_version.py")
    shutil.copy2(ROOT / "VERSION", root / "VERSION")
    _write(
        root / "sdk" / "pyproject.toml",
        f'[project]\nname = "guardtrellis"\nversion = "{VERSION}"\n',
    )
    cc = root / "arms" / "claude-code"
    _write(
        cc / ".claude-plugin" / "marketplace.json",
        {
            "name": "guardtrellis",
            "owner": {"name": "GuardTrellis"},
            "metadata": {"version": VERSION},
            "plugins": [{"name": "guardtrellis", "source": "./plugin"}],
        },
    )
    _write(
        cc / "plugin" / ".claude-plugin" / "plugin.json",
        {"name": "guardtrellis", "version": VERSION, "hooks": "./hooks/hooks.json"},
    )
    _write(cc / "plugin" / "hooks" / "hooks.json", {"hooks": {}})
    cu = root / "arms" / "cursor"
    _write(
        cu / ".cursor-plugin" / "marketplace.json",
        {
            "name": "guardtrellis-cursor-marketplace",
            "owner": {"name": "GuardTrellis"},
            "metadata": {"version": VERSION},
            "plugins": [{"name": "guardtrellis-cursor", "source": "./plugin"}],
        },
    )
    _write(
        cu / "plugin" / ".cursor-plugin" / "plugin.json",
        {"name": "guardtrellis-cursor", "version": cursor_version, "hooks": "hooks/hooks.json"},
    )
    _write(cu / "plugin" / "hooks" / "hooks.json", {"version": 1, "hooks": {}})
    schemas = root / "tests" / "arms" / "schemas"
    named = {"type": "object", "required": ["name"]}
    hooks = {"type": "object", "required": ["hooks"]}
    for name, schema in {
        "claude-code-plugin-manifest.json": named,
        "claude-code-marketplace.json": named,
        "claude-code-settings.json": hooks,
        "cursor-plugin.schema.json": named,
        "cursor-marketplace.schema.json": named,
        "cursor-hooks.schema.json": hooks,
    }.items():
        _write(schemas / name, schema)
    return root


def fake_claude(tmp_path: Path, monkeypatch, *, passes: bool) -> None:
    """A `claude` first on PATH that passes or fails every `plugin validate`."""
    directory = tmp_path / "bin"
    directory.mkdir(exist_ok=True)
    script = directory / "claude"
    if passes:
        script.write_text("#!/bin/sh\necho 'Validation passed'\nexit 0\n")
    else:
        script.write_text("#!/bin/sh\necho 'plugin.json: name: Required'\nexit 1\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ.get('PATH', '')}")


ARMS_ONLY = ["--skip", "pypi", "--skip", "binary", "--skip", "vsix", "--skip", "render"]
CLAUDE_BUNDLE = f"guardtrellis-claude-code-{VERSION}.zip"
CURSOR_BUNDLE = f"guardtrellis-cursor-{VERSION}.zip"


# --- "not run" is never "passed" ----------------------------------------------------------------


def test_a_validator_whose_tool_is_missing_is_not_run_never_passed(tmp_path, monkeypatch):
    hide(monkeypatch, tools=("claude",))
    code, manifest = run(tmp_path / "out", *ARMS_ONLY, root=arms_root(tmp_path))
    bundle = by_name(manifest)[CLAUDE_BUNDLE]
    assert validator(bundle, "claude-plugin-validate")["result"] == "not run"
    assert validator(bundle, "json-schema")["result"] == "passed"
    assert bundle["result"] == "not run"
    assert manifest["result"] == "incomplete" and code == 0
    assert "claude-plugin-validate" in manifest["validators_not_run"]
    for item in manifest["artifacts"]:
        if item["result"] == "passed":
            assert item["validators"]
            assert all(v["result"] == "passed" for v in item["validators"])


def test_an_artifact_counts_as_passed_only_when_every_validator_ran_and_passed():
    item = dr.Artifact("a", "kind", ("pypi",), built=True)
    assert item.result == "not run"  # built, but nothing checked it
    item.check("version", "passed")
    assert item.result == "passed"
    item.check("twine", "not run", "twine is not installed")
    assert item.result == "not run"
    item.check("pypi-metadata", "failed", "wrong name")
    assert item.result == "failed"
    assert dr.Artifact("b", "kind", ("pypi",)).result == "not built"
    with pytest.raises(ValueError):
        dr.Check("twine", "skipped")


def test_a_required_validator_that_cannot_run_fails_the_run(tmp_path, monkeypatch):
    hide(monkeypatch, tools=("claude",))
    code, manifest = run(
        tmp_path / "out",
        *ARMS_ONLY,
        "--require",
        "claude-plugin-validate",
        root=arms_root(tmp_path),
    )
    assert code == 1 and manifest["result"] == "failed"
    assert any("claude-plugin-validate" in reason for reason in manifest["reasons"])


def test_a_required_validator_that_never_applied_fails_the_run(tmp_path):
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--require", "twine")
    assert code == 1 and manifest["result"] == "failed"


def test_a_missing_python_tool_is_not_run(tmp_path, monkeypatch):
    hide(monkeypatch, modules=("twine",))
    code, manifest = run(
        tmp_path / "out", "--skip", "binary", "--skip", "vsix", "--skip", "arms", "--skip", "render"
    )
    wheel = by_name(manifest)[f"guardtrellis-{VERSION}-py3-none-any.whl"]
    assert validator(wheel, "twine")["result"] == "not run"
    assert validator(wheel, "pypi-metadata")["result"] == "passed"
    assert validator(wheel, "version")["result"] == "passed"
    assert wheel["result"] == "not run" and wheel["version"] == VERSION
    sbom = by_name(manifest)[f"guardtrellis-{VERSION}-py3-none-any.whl.cdx.json"]
    assert sbom["result"] == "passed"
    assert code == 0 and manifest["result"] == "incomplete"


# --- failures fail the run ----------------------------------------------------------------------


def test_a_failed_store_validator_fails_the_run(tmp_path, monkeypatch):
    fake_claude(tmp_path, monkeypatch, passes=False)
    code, manifest = run(tmp_path / "out", *ARMS_ONLY, root=arms_root(tmp_path))
    bundle = by_name(manifest)[CLAUDE_BUNDLE]
    assert validator(bundle, "claude-plugin-validate")["result"] == "failed"
    assert bundle["result"] == "failed"
    assert code == 1 and manifest["result"] == "failed"


def test_a_passing_store_validator_passes(tmp_path, monkeypatch):
    fake_claude(tmp_path, monkeypatch, passes=True)
    code, manifest = run(tmp_path / "out", *ARMS_ONLY, root=arms_root(tmp_path))
    items = by_name(manifest)
    assert items[CLAUDE_BUNDLE]["result"] == "passed"
    assert items[CURSOR_BUNDLE]["result"] == "passed"
    assert code == 0 and manifest["version_agreement"]["result"] == "passed"


def test_a_version_mismatch_fails_the_run(tmp_path, monkeypatch):
    fake_claude(tmp_path, monkeypatch, passes=True)
    root = arms_root(tmp_path, cursor_version="0.0.1")
    code, manifest = run(tmp_path / "out", *ARMS_ONLY, root=root)
    bundle = by_name(manifest)[CURSOR_BUNDLE]
    assert validator(bundle, "version")["result"] == "failed"
    assert manifest["version_agreement"]["result"] == "failed"
    assert code == 1 and manifest["result"] == "failed"


def test_a_schema_violation_fails_the_run(tmp_path, monkeypatch):
    fake_claude(tmp_path, monkeypatch, passes=True)
    root = arms_root(tmp_path)
    _write(root / "arms" / "cursor" / "plugin" / "hooks" / "hooks.json", {"version": 1})
    code, manifest = run(tmp_path / "out", *ARMS_ONLY, root=root)
    assert validator(by_name(manifest)[CURSOR_BUNDLE], "json-schema")["result"] == "failed"
    assert code == 1


def test_a_marketplace_entry_outside_the_bundle_fails(tmp_path, monkeypatch):
    fake_claude(tmp_path, monkeypatch, passes=True)
    root = arms_root(tmp_path)
    market = root / "arms" / "cursor" / ".cursor-plugin" / "marketplace.json"
    data = json.loads(market.read_text())
    data["plugins"][0]["source"] = "../elsewhere"
    market.write_text(json.dumps(data))
    code, manifest = run(tmp_path / "out", *ARMS_ONLY, root=root)
    assert validator(by_name(manifest)[CURSOR_BUNDLE], "bundle")["result"] == "failed"
    assert code == 1


# --- every artifact ---------------------------------------------------------------------------


def expected_artifacts(root: Path) -> set[str]:
    """Every file a release publishes, named from targets.toml independently of dry_run.py."""
    config = gt_targets.load(root / "packaging" / "targets.toml")
    names = {f"guardtrellis-{VERSION}-py3-none-any.whl", f"guardtrellis-{VERSION}.tar.gz"}
    names |= {f"{n}.cdx.json" for n in list(names)}
    names.add("SHA256SUMS")
    package = root / "arms" / "vscode" / "package.json"
    extension = json.loads(package.read_text())["name"] if package.is_file() else None
    for name, target in config.targets.items():
        archive = f"guardtrellis-{VERSION}-{name}{target.ext}"
        names |= {archive, f"{archive}.cdx.json", f"guardtrellis-{VERSION}-{name}.manifest.json"}
        if target.os == "darwin":
            names.add(f"guardtrellis-{VERSION}-{name}.pkg")
        if extension:
            vsix = f"{extension}-{target.vscode_target}-{VERSION}.vsix"
            names |= {vsix, f"{vsix}.cdx.json"}
    names |= {"install.sh", "install.ps1", "guardtrellis.rb", "guardtrellis.json"}
    names |= {
        f"GuardTrellis.GuardTrellis{suffix}.yaml" for suffix in ("", ".installer", ".locale.en-US")
    }
    arms = root / "arms"
    if (arms / "claude-code").is_dir():
        names |= {
            f"guardtrellis-claude-code-{VERSION}.zip",
            "claude-code-managed-settings.plugin.json",
        }
    if (arms / "cursor").is_dir():
        names.add(f"guardtrellis-cursor-{VERSION}.zip")
    if (arms / "codex").is_dir():
        names.add("codex-requirements.toml")
    if (arms / "copilot").is_dir():
        names |= {"copilot-hooks.json", "copilot-setup-steps.yml"}
    return names


def test_the_manifest_lists_every_artifact_built_or_not(tmp_path):
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER)
    items = by_name(manifest)
    assert set(items) == expected_artifacts(ROOT)
    assert len(items) == len(manifest["artifacts"])
    for item in manifest["artifacts"]:
        assert item["result"] in ("passed", "failed", "not run", "not built")
        assert item["stores"], item["artifact"]
        if item["result"] == "not built":
            assert item["note"], item["artifact"]  # says why
            assert item["sha256"] is None and item["path"] is None
        else:
            path = tmp_path / "out" / item["path"]
            assert dr.checks.sha256_file(path) == item["sha256"]
    assert manifest["published"] is False and manifest["mode"] == "dry-run"
    assert code == 0


def test_rendered_copies_pin_this_release_and_say_when_a_pin_is_a_stand_in(tmp_path):
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER)
    items = by_name(manifest)
    for name in ("install.sh", "guardtrellis.rb", "guardtrellis.json"):
        item = items[name]
        assert item["version"] == VERSION and item["stand_in"] is True
        assert validator(item, "rendered-pins")["result"] == "passed"
    text = (tmp_path / "out" / items["install.sh"]["path"]).read_text()
    assert f"GT_VERSION='{VERSION}' # @rendered version" in text
    assert "GT_SHA256SUMS_SHA256='' # @rendered" not in text
    assert any("stand-in" in blocker for blocker in manifest["blockers"])
    assert any("trusted root" in blocker for blocker in manifest["blockers"])
    assert manifest["result"] == "incomplete" and code == 0


def test_release_mode_accepts_nothing_less_than_everything(tmp_path, monkeypatch):
    hide(monkeypatch, tools=("node", "npm", "claude"), modules=("hatchling", "PyInstaller"))
    code, manifest = run(tmp_path / "out", "--release")
    assert manifest["mode"] == "release"
    assert code == 1 and manifest["result"] == "failed"
    assert any(reason.startswith("--release") for reason in manifest["reasons"])
    assert by_name(manifest)[f"guardtrellis-{VERSION}.tar.gz"]["result"] == "not built"


# --- arguments and the output directory -------------------------------------------------------


def test_release_mode_refuses_skipping(tmp_path):
    assert dr.main(["--out", str(tmp_path / "out"), "--release", "--skip", "pypi"]) == 2
    assert not (tmp_path / "out").exists()


def test_the_output_directory_must_be_new_or_empty_and_not_a_link(tmp_path):
    used = tmp_path / "used"
    used.mkdir()
    (used / "old.whl").write_text("stale")
    assert dr.main(["--out", str(used), *ALL_BUT_RENDER]) == 2
    assert sorted(p.name for p in used.iterdir()) == ["old.whl"]
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target)
    assert dr.main(["--out", str(link), *ALL_BUT_RENDER]) == 2
    assert list(target.iterdir()) == []


def test_tools_get_no_token_and_a_home_inside_the_output(tmp_path):
    base = {
        "PATH": "/usr/bin",
        "GITHUB_TOKEN": "x",
        "GH_TOKEN": "x",
        "VSCE_PAT": "x",
        "OVSX_PAT": "x",
        "TWINE_PASSWORD": "x",
        "NODE_AUTH_TOKEN": "x",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x",
        "ANTHROPIC_API_KEY": "x",
        "HOME": "/root",
        "XDG_STATE_HOME": "/root/.local/state",
    }
    env = dr.tool_env(tmp_path / "work", base)
    assert env["PATH"] == "/usr/bin"
    for name in base:
        if name not in ("PATH", "HOME", "XDG_STATE_HOME"):
            assert name not in env, name
    for name in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        assert Path(env[name]).is_relative_to(tmp_path / "work"), name
    assert Path(env["TMPDIR"]).is_relative_to(tmp_path / "work")
    assert Path(env["npm_config_cache"]).is_relative_to(tmp_path / "work")


def test_the_dry_run_never_asks_a_tool_to_publish(tmp_path, monkeypatch):
    started: list[list[str]] = []
    real_run = dr.Tools.run

    def record(self, log, argv, cwd, **kwargs):
        started.append([str(a) for a in argv])
        return real_run(self, log, argv, cwd, **kwargs)

    monkeypatch.setattr(dr.Tools, "run", record)
    fake_claude(tmp_path, monkeypatch, passes=True)
    run(tmp_path / "out", *ARMS_ONLY, root=arms_root(tmp_path))
    run(tmp_path / "out2", *ALL_BUT_RENDER)
    assert started
    verbs = {"publish", "upload", "push", "deploy"}
    for argv in started:
        assert not verbs & {part.lower() for part in argv}, argv
    # And no command word in the scripts could ask for it.
    for source in RELEASE.glob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        words = {
            node.value.lower()
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        }
        assert not verbs & words, source.name


# --- the workflow release.yml will call, and its summary ----------------------------------------


def test_the_workflow_runs_this_script_and_can_be_called_by_release_yml():
    yaml = pytest.importorskip("yaml")
    path = ROOT / ".github" / "workflows" / "release-dry-run.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    triggers = workflow[True]  # YAML 1.1 reads the key `on` as true
    inputs = triggers["workflow_call"]["inputs"]
    assert inputs["release"]["type"] == "boolean" and inputs["release"]["default"] is False
    assert workflow["permissions"] == {"contents": "read"}
    (job,) = workflow["jobs"].values()
    scripts = "\n".join(step.get("run", "") for step in job["steps"])
    assert "python scripts/release/dry_run.py" in scripts
    assert "args+=(--release)" in scripts
    required = set(re.findall(r"--require (\w[\w-]*)", scripts))
    loop = re.search(r"for validator in ([^;]+);", scripts, re.S)
    required |= set(loop.group(1).replace("\\", " ").split())
    assert required and required <= set(dr.VALIDATORS), required - set(dr.VALIDATORS)
    assert "secrets." not in path.read_text(encoding="utf-8")


def test_the_job_summary_lists_every_artifact(tmp_path):
    summary = _load("summary")
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER)
    text = summary.markdown(manifest)
    assert text.startswith(f"### Release dry run {VERSION}: {manifest['result']}")
    for item in manifest["artifacts"]:
        assert f"`{item['artifact']}`" in text
    manifest["artifacts"][0]["note"] = "a | b"
    assert "a \\| b" in summary.markdown(manifest)


# --- other targets' builds, from --prebuilt ------------------------------------------------------


def fake_prebuilt(directory: Path, targets=None, *, tamper: str | None = None) -> Path:
    """Release archives, build manifests and SBOMs for ``targets`` (default: all) in the
    layout packaging/targets.toml names, as binaries.yml would hand them over."""
    import hashlib
    import tarfile
    import zipfile

    from guardtrellis import delivery

    config = gt_targets.load(ROOT / "packaging" / "targets.toml")
    directory.mkdir(parents=True, exist_ok=True)
    for name in targets or list(config.targets):
        target = config.target(name)
        root_name = config.archive_root(VERSION, name)
        folder = directory / ".build" / name / root_name
        (folder / "_internal").mkdir(parents=True)
        exe = folder / target.executable
        exe.write_bytes(b"fake binary " + name.encode())
        exe.chmod(0o755)
        (folder / "_internal" / "base_library.zip").write_bytes(b"library")
        raw = delivery.build_manifest(folder, version=VERSION, target=name)
        (folder / delivery.MANIFEST_NAME).write_bytes(raw)
        (directory / config.manifest_asset(VERSION, name)).write_bytes(raw)
        if tamper == name:
            (folder / "_internal" / "base_library.zip").write_bytes(b"changed after the build")
        archive = directory / config.archive_name(VERSION, name)
        if target.ext == ".zip":
            with zipfile.ZipFile(archive, "w") as bundle:
                for path in sorted(folder.rglob("*")):
                    bundle.write(path, path.relative_to(folder.parent).as_posix())
        else:
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.add(folder, arcname=root_name)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "component": {"version": VERSION, "hashes": [{"alg": "SHA-256", "content": digest}]}
            },
        }
        (directory / config.sbom_name(archive.name)).write_text(json.dumps(sbom))
    shutil.rmtree(directory / ".build")
    return directory


def test_prebuilt_archives_are_checked_against_their_build_manifests(tmp_path):
    prebuilt = fake_prebuilt(tmp_path / "prebuilt", ["windows-x64", "linux-arm64"])
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    items = by_name(manifest)
    for name in (
        f"guardtrellis-{VERSION}-windows-x64.zip",
        f"guardtrellis-{VERSION}-linux-arm64.tar.gz",
    ):
        item = items[name]
        assert item["result"] == "passed" and item["note"] == "from --prebuilt", item
        assert validator(item, "build-manifest")["result"] == "passed"
        assert items[f"{name}.cdx.json"]["result"] == "passed"
    assert items[f"guardtrellis-{VERSION}-darwin-x64.tar.gz"]["result"] == "not built"
    sums = (tmp_path / "out" / "assets" / "SHA256SUMS").read_text()
    assert f"guardtrellis-{VERSION}-windows-x64.zip" in sums
    assert f"guardtrellis-{VERSION}-windows-x64.manifest.json" in sums
    assert code == 0


def test_a_prebuilt_archive_that_differs_from_its_manifest_fails_the_run(tmp_path):
    prebuilt = fake_prebuilt(tmp_path / "prebuilt", ["linux-arm64"], tamper="linux-arm64")
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    item = by_name(manifest)[f"guardtrellis-{VERSION}-linux-arm64.tar.gz"]
    assert validator(item, "build-manifest")["result"] == "failed"
    assert code == 1 and manifest["result"] == "failed"


def test_with_every_target_and_the_trusted_root_nothing_pins_a_stand_in(tmp_path):
    prebuilt = fake_prebuilt(tmp_path / "prebuilt")
    root_file = tmp_path / "trusted_root.jsonl"
    root_file.write_text('{"mediaType": "application/vnd.dev.sigstore.trustedroot+json"}\n')
    code, manifest = run(
        tmp_path / "out",
        *ALL_BUT_RENDER,
        "--prebuilt",
        str(prebuilt),
        "--trusted-root",
        str(root_file),
    )
    items = by_name(manifest)
    install = items["install.sh"]
    assert install["stand_in"] is False and install["result"] == "passed"
    text = (tmp_path / "out" / install["path"]).read_text()
    sums = dr.checks.sha256_file(tmp_path / "out" / "assets" / "SHA256SUMS")
    assert f"GT_SHA256SUMS_SHA256='{sums}' # @rendered sha256sums" in text
    assert f"'{dr.checks.sha256_file(root_file)}' # @rendered trusted-root" in text
    assert not any("stand-in" in blocker for blocker in manifest["blockers"])
    assert code == 0
