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
import tomllib
from pathlib import Path

import pytest
from release_fakes import fake_prebuilt, needs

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
# The SDK alone may be a release candidate of VERSION (scripts/check_version.py).
SDK_VERSION = tomllib.loads((ROOT / "sdk" / "pyproject.toml").read_text(encoding="utf-8"))[
    "project"
]["version"]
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
    needs("jsonschema")  # the schema checks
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
    # The PyPI stage builds with this interpreter's hatchling, which the SDK's environment
    # has (platform.yml); a bare python3 may not.
    needs("hatchling", required=False)
    hide(monkeypatch, modules=("twine",))
    code, manifest = run(
        tmp_path / "out", "--skip", "binary", "--skip", "vsix", "--skip", "arms", "--skip", "render"
    )
    wheel = by_name(manifest)[f"guardtrellis-{SDK_VERSION}-py3-none-any.whl"]
    assert validator(wheel, "twine")["result"] == "not run"
    assert validator(wheel, "pypi-metadata")["result"] == "passed"
    assert validator(wheel, "version")["result"] == "passed"
    assert wheel["result"] == "not run" and wheel["version"] == SDK_VERSION
    sbom = by_name(manifest)[f"guardtrellis-{SDK_VERSION}-py3-none-any.whl.cdx.json"]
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


def test_an_sdk_candidate_may_be_rehearsed_but_never_released(tmp_path):
    root = arms_root(tmp_path)
    project = root / "sdk" / "pyproject.toml"
    project.write_text(f'[project]\nname = "guardtrellis"\nversion = "{VERSION}rc7"\n')

    def agreement(release: bool) -> dict:
        out = tmp_path / f"out-{release}"
        rehearsal = dr.DryRun(dr.Options(root=root, out=out, release=release))
        assert rehearsal.wheel() == f"guardtrellis-{VERSION}rc7-py3-none-any.whl"
        rehearsal.check_version_agreement()
        return rehearsal.version_agreement

    assert agreement(False)["result"] == "passed"
    refused = agreement(True)
    assert refused["result"] == "failed" and f"{VERSION}rc7" in refused["detail"]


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
    names = {f"guardtrellis-{SDK_VERSION}-py3-none-any.whl", f"guardtrellis-{SDK_VERSION}.tar.gz"}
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
    names.add("trusted_root.jsonl")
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
        assert item["result"] in dr.RESULTS
        assert item["stores"], item["artifact"]
        if item["result"] == "not built":
            assert item["note"], item["artifact"]  # says why
            assert item["sha256"] is None and item["path"] is None
        else:
            path = tmp_path / "out" / item["path"]
            assert dr.checks.sha256_file(path) == item["sha256"]
    assert manifest["published"] is False and manifest["mode"] == "dry-run"
    assert code == 0


def test_copies_made_from_stand_ins_say_so_and_are_never_passed(tmp_path):
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER)
    items = by_name(manifest)
    for name in ("install.sh", "install.ps1", "guardtrellis.rb", "guardtrellis.json"):
        item = items[name]
        assert item["version"] == VERSION and item["stand_in"] is True, item
        assert item["result"] == "stand-in"
        assert validator(item, "rendered-pins")["result"] == "passed"
    root = items["trusted_root.jsonl"]
    assert root["stand_in"] is True and root["result"] == "stand-in"
    assert root["path"].startswith("work/"), "a stand-in never sits among the release files"
    text = (tmp_path / "out" / items["install.sh"]["path"]).read_text()
    assert f"GT_VERSION='{VERSION}' # @rendered version" in text
    assert "GT_SHA256SUMS_SHA256='STAND-IN:SHA256SUMS' # @rendered sha256sums" in text
    assert "GT_TRUSTED_ROOT_SHA256='STAND-IN:trusted_root.jsonl' # @rendered trusted-root" in text
    formula = (tmp_path / "out" / items["guardtrellis.rb"]["path"]).read_text()
    hashes = re.findall(r'sha256 "([^"]*)"', formula)
    assert hashes and all(h.startswith("STAND-IN:guardtrellis-") for h in hashes), hashes
    winget = (
        tmp_path / "out" / items["GuardTrellis.GuardTrellis.installer.yaml"]["path"]
    ).read_text()
    assert "InstallerSha256: 'STAND-IN:" in winget
    assert any("stand-in" in blocker for blocker in manifest["blockers"])
    assert any("trusted root" in blocker for blocker in manifest["blockers"])
    assert "install.sh" in manifest["destinations"]["not publishable"]
    stand_ins = {item["artifact"] for item in manifest["artifacts"] if item["result"] == "stand-in"}
    with_hashes = {"install.sh", "install.ps1", "guardtrellis.rb", "guardtrellis.json"}
    with_hashes |= {"GuardTrellis.GuardTrellis.installer.yaml", "trusted_root.jsonl"}
    if (ROOT / "arms" / "copilot").is_dir():
        with_hashes.add("copilot-setup-steps.yml")  # it pins install.sh and SHA256SUMS
    assert stand_ins == with_hashes
    assert manifest["result"] == "incomplete" and code == 0


def test_release_mode_accepts_nothing_less_than_everything(tmp_path, monkeypatch):
    hide(monkeypatch, tools=("node", "npm", "claude"), modules=("hatchling", "PyInstaller"))
    code, manifest = run(tmp_path / "out", "--release")
    assert manifest["mode"] == "release"
    assert code == 1 and manifest["result"] == "failed"
    assert any(reason.startswith("--release") for reason in manifest["reasons"])
    assert by_name(manifest)[f"guardtrellis-{SDK_VERSION}.tar.gz"]["result"] == "not built"
    host = by_name(manifest)[f"guardtrellis-{VERSION}-linux-x64.tar.gz"]
    assert host["result"] == "not built" and "--release builds no binary" in host["note"]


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


def test_tools_get_an_allowlisted_environment_with_no_credential(tmp_path):
    base = {
        "PATH": "/usr/bin",
        "LANG": "C.UTF-8",
        "SSL_CERT_FILE": "/etc/ssl/cert.pem",
        "HTTPS_PROXY": "http://user:pass@proxy.invalid:3128",
        "NO_PROXY": "localhost,127.0.0.1",
        "GITHUB_TOKEN": "x",
        "GH_TOKEN": "x",
        "VSCE_PAT": "x",
        "OVSX_PAT": "x",
        "TWINE_PASSWORD": "x",
        "NODE_AUTH_TOKEN": "x",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x",
        "ANTHROPIC_API_KEY": "x",
        "PIP_INDEX_URL": "https://user:pass@index.invalid/simple",
        "UV_INDEX_URL": "https://user:pass@index.invalid/simple",
        "npm_config_registry": "https://user:pass@registry.invalid/",
        "NETRC": "/root/.netrc",
        "NPM_CONFIG_USERCONFIG": "/root/.npmrc",
        "AWS_ACCESS_KEY_ID": "x",
        "GIT_ASKPASS": "/usr/bin/askpass",
        "HOME": "/root",
        "XDG_STATE_HOME": "/root/.local/state",
    }
    env = dr.tool_env(tmp_path / "work", base)
    assert env["PATH"] == "/usr/bin" and env["LANG"] == "C.UTF-8"
    assert env["SSL_CERT_FILE"] == "/etc/ssl/cert.pem" and env["NO_PROXY"] == base["NO_PROXY"]
    assert env["HTTPS_PROXY"] == "http://proxy.invalid:3128"  # no user name or password
    for name in base:
        if name not in ("PATH", "LANG", "SSL_CERT_FILE", "HTTPS_PROXY", "NO_PROXY"):
            assert env.get(name) != base[name], name
    assert not any("pass" in value for value in env.values())
    for name in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        assert Path(env[name]).is_relative_to(tmp_path / "work"), name
    for name in ("TMPDIR", "npm_config_cache", "npm_config_userconfig", "GIT_CONFIG_GLOBAL"):
        assert Path(env[name]).is_relative_to(tmp_path / "work"), name
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    configs = {
        env[n] for n in ("npm_config_userconfig", "npm_config_globalconfig", "GIT_CONFIG_GLOBAL")
    }
    assert len(configs) == 3  # npm refuses one file as both its user and global config
    assert all(Path(c).read_text() == "" for c in configs)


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


# --- the workflow release-platform.yml will call, and its summary ----------------------------------------


def test_the_workflow_runs_this_script_and_can_be_called_by_release_yml():
    yaml = needs("yaml")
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
    assert "| `install.sh` | **stand-in** (not publishable) |" in text
    for item in manifest["artifacts"]:
        assert f"`{item['artifact']}`" in text
    manifest["artifacts"][0]["note"] = "a | b"
    assert "a \\| b" in summary.markdown(manifest)


# --- other targets' builds, from --prebuilt ------------------------------------------------------


def _vsix_run(tmp_path, licenses, *, tamper=None):
    prebuilt = fake_prebuilt(
        tmp_path / "prebuilt", list(licenses), python_licenses=licenses, tamper=tamper
    )
    dry = dr.DryRun(
        dr.Options(
            out=dr.prepare_out(tmp_path / "out"), prebuilt=prebuilt, skip=frozenset({"binary"})
        )
    )
    dry.host = None  # the fake archives cannot run conformance
    dry.stage_binary()
    return dry


def test_vsix_uses_each_targets_cpython_licence(tmp_path, monkeypatch):
    licenses = {"windows-x64": b"Windows conditions", "linux-arm64": b"Linux conditions"}
    dry = _vsix_run(tmp_path, licenses)
    dry.binary_python_used = sys.executable
    monkeypatch.setattr(dry, "prepare_extension", lambda: (tmp_path, "", False))
    supplied = {}

    def capture(log, argv, cwd, **kwargs):
        if log == "vscode-python-paths":
            return dr.Done(0, f"{tmp_path}\n")
        assert log.startswith("vscode-notices-")
        path = Path(argv[argv.index("--python-license") + 1])
        supplied[log.removeprefix("vscode-notices-")] = path.read_bytes()
        return dr.Done(1, "stop after inspecting the notice input")

    monkeypatch.setattr(dry.tools, "run", capture)
    dry.stage_vsix()
    assert supplied == licenses


@pytest.mark.parametrize(
    ("text", "tamper"),
    [(None, None), (b" \n", None), (b"Windows conditions", "windows-x64")],
    ids=["missing", "blank", "unverified-archive"],
)
def test_vsix_refuses_an_unverified_cpython_licence(tmp_path, monkeypatch, text, tamper):
    dry = _vsix_run(tmp_path, {"windows-x64": text}, tamper=tamper)
    monkeypatch.setattr(dry, "prepare_extension", lambda: pytest.fail("unexpected npm build"))
    dry.stage_vsix()
    vsix = next(a for a in dry.artifacts.values() if a.kind == "vsix" and "win32-x64" in a.artifact)
    assert vsix.result == "failed"
    assert "CPython" in vsix.checks[-1].detail


def test_prebuilt_archives_are_checked_against_their_build_manifests(tmp_path, monkeypatch):
    # The fixture executables are text files, even on a matching host. The separate
    # host conformance test below checks that the real suite rejects them.
    targets = ["windows-x64", "linux-arm64"]
    calls: list = []
    passing_conformance(monkeypatch, calls)
    prebuilt = fake_prebuilt(tmp_path / "prebuilt", targets)
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    host = manifest["host_target"]
    assert [target for target, _ in calls] == ([host] if host in targets else [])
    items = by_name(manifest)
    for name in (
        f"guardtrellis-{VERSION}-windows-x64.zip",
        f"guardtrellis-{VERSION}-linux-arm64.tar.gz",
    ):
        item = items[name]
        assert item["result"] == "passed" and item["origin"] == "prebuilt", item
        assert item["note"].startswith("from --prebuilt")
        assert validator(item, "build-manifest")["result"] == "passed"
        assert validator(item, "prebuilt-sums")["result"] == "passed"
        assert items[f"{name}.cdx.json"]["result"] == "passed"
    assert items[f"guardtrellis-{VERSION}-darwin-x64.tar.gz"]["result"] == "not built"
    sums = (tmp_path / "out" / "assets" / "SHA256SUMS").read_text()
    assert f"guardtrellis-{VERSION}-windows-x64.zip" in sums
    assert f"guardtrellis-{VERSION}-windows-x64.manifest.json" in sums
    assert code == 0


def test_a_prebuilt_archive_that_differs_from_its_manifest_fails_the_run(tmp_path, monkeypatch):
    passing_conformance(monkeypatch)
    prebuilt = fake_prebuilt(tmp_path / "prebuilt", ["linux-arm64"], tamper="linux-arm64")
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    item = by_name(manifest)[f"guardtrellis-{VERSION}-linux-arm64.tar.gz"]
    assert validator(item, "build-manifest")["result"] == "failed"
    assert code == 1 and manifest["result"] == "failed"


@pytest.fixture
def host_archive():
    config = gt_targets.load(ROOT / "packaging" / "targets.toml")
    target = needs("guardtrellis.delivery").current_target()
    assert target is not None, "these prebuilt binary tests need a supported host"
    return target, config.archive_name(VERSION, target)


def passing_conformance(monkeypatch, calls: list | None = None):
    """Stand in for the conformance suite (a fake binary cannot pass it), recording calls."""

    def fake(self, target, archive, exe):
        if calls is not None:
            calls.append((target.name, exe))
        archive.check("conformance", "passed", "stubbed in this test")

    monkeypatch.setattr(dr.DryRun, "run_conformance", fake)


def test_with_every_target_and_the_trusted_root_nothing_pins_a_stand_in(
    tmp_path, monkeypatch, host_archive
):
    calls: list = []
    passing_conformance(monkeypatch, calls)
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
    expected_host, _ = host_archive
    assert manifest["host_target"] == expected_host
    assert [target for target, _ in calls] == [expected_host]
    assert "STAND-IN" not in (tmp_path / "out" / items["guardtrellis.rb"]["path"]).read_text()
    for name in (
        "guardtrellis.rb",
        "guardtrellis.json",
        "GuardTrellis.GuardTrellis.installer.yaml",
    ):
        assert validator(items[name], "package-hashes")["result"] == "passed", items[name]
    assert items["trusted_root.jsonl"]["path"] == "assets/trusted_root.jsonl"
    assert items["install.sh"]["path"] == "assets/install.sh"
    assert validator(items["SHA256SUMS"], "sha256sums")["result"] == "passed"
    sums = (tmp_path / "out" / "assets" / "SHA256SUMS").read_text()
    for unlisted in ("install.sh", "install.ps1", "trusted_root.jsonl"):
        assert unlisted not in sums
    for target in ("darwin-arm64", "darwin-x64"):
        pkg = items[f"guardtrellis-{VERSION}-{target}.pkg"]
        assert pkg["result"] == "passed" and validator(pkg, "pkg")["result"] == "passed", pkg
    assert code == 0


# --- B1: a release's binaries come only from binaries.yml ---------------------------------------


def built_binaries(started: list[list[str]]) -> list[list[str]]:
    return [argv for argv in started if any(a.endswith("build.py") for a in argv)]


def record_tools(monkeypatch) -> list[list[str]]:
    started: list[list[str]] = []
    real_run = dr.Tools.run

    def record(self, log, argv, cwd, **kwargs):
        started.append([str(a) for a in argv])
        return real_run(self, log, argv, cwd, **kwargs)

    monkeypatch.setattr(dr.Tools, "run", record)
    return started


def test_release_mode_builds_no_binary_and_takes_every_target_from_prebuilt(
    tmp_path, monkeypatch, host_archive
):
    started = record_tools(monkeypatch)
    calls: list = []
    passing_conformance(monkeypatch, calls)
    hide(monkeypatch, tools=("node", "npm", "claude"), modules=("hatchling",))
    prebuilt = fake_prebuilt(tmp_path / "prebuilt")
    code, manifest = run(tmp_path / "out", "--release", "--prebuilt", str(prebuilt))
    assert built_binaries(started) == []
    items = by_name(manifest)
    for target in ("linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64"):
        archive = items[f"guardtrellis-{VERSION}-{target}.tar.gz"]
        assert archive["origin"] == "prebuilt" and archive["result"] == "passed", archive
    expected_host, host_name = host_archive
    assert manifest["host_target"] == expected_host
    assert [target for target, _ in calls] == [expected_host]
    assert manifest["mode"] == "release" and code == 1  # no PyPI build or VSIX here
    # No latency report is supplied, even for the archive that ran conformance here.
    intel = items[f"guardtrellis-{VERSION}-darwin-x64.tar.gz"]["note"]
    assert "Intel Mac" in intel and "without enforcing" in intel
    for name, item in items.items():
        if item["kind"] == "binary-archive":
            assert "latency gate ran" not in item["note"]
            assert "latency" in item["note"]
            assert ("Check conformance" in item["note"]) == (name != host_name)
    assert any("physical Macs" in later for later in manifest["later"])
    assert intel in dr.summary(manifest)
    assert intel in _load("summary").markdown(manifest)


def test_without_release_a_prebuilt_host_archive_is_taken_not_rebuilt(
    tmp_path, monkeypatch, host_archive
):
    started = record_tools(monkeypatch)
    passing_conformance(monkeypatch)
    target, archive = host_archive
    prebuilt = fake_prebuilt(tmp_path / "prebuilt", [target])
    code, manifest = run(
        tmp_path / "out", "--skip", "pypi", "--skip", "vsix", "--skip", "arms", "--skip",
        "render", "--prebuilt", str(prebuilt),
    )  # fmt: skip
    assert built_binaries(started) == []
    host = by_name(manifest)[archive]
    assert host["origin"] == "prebuilt" and host["result"] == "passed"
    assert validator(host, "conformance")["result"] == "passed"
    if target.startswith("linux-"):
        assert validator(host, "glibc-floor")["result"] == "passed"


def test_a_prebuilt_file_must_match_the_sha256sums_it_came_with(tmp_path, monkeypatch):
    passing_conformance(monkeypatch)
    prebuilt = fake_prebuilt(tmp_path / "prebuilt", ["linux-arm64"])
    sums = prebuilt / "SHA256SUMS"
    archive = f"guardtrellis-{VERSION}-linux-arm64.tar.gz"
    lines = [
        ("0" * 64 + "  " + archive) if line.endswith(archive) else line
        for line in sums.read_text().splitlines()
    ]
    sums.write_text("\n".join(lines) + "\n")
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    assert validator(by_name(manifest)[archive], "prebuilt-sums")["result"] == "failed"
    assert code == 1
    sums.unlink()
    code, manifest = run(tmp_path / "out2", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    assert validator(by_name(manifest)[archive], "prebuilt-sums")["result"] == "not run"


def test_a_linux_archive_needing_a_newer_glibc_fails(tmp_path, monkeypatch):
    passing_conformance(monkeypatch)
    prebuilt = fake_prebuilt(
        tmp_path / "prebuilt", ["linux-arm64"], glibc={"linux-arm64": ["GLIBC_2.17", "GLIBC_2.28"]}
    )
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    item = by_name(manifest)[f"guardtrellis-{VERSION}-linux-arm64.tar.gz"]
    check = validator(item, "glibc-floor")
    assert check["result"] == "failed" and "GLIBC_2.28" in check["detail"], check
    assert code == 1
    prebuilt = fake_prebuilt(
        tmp_path / "ok", ["linux-arm64"], glibc={"linux-arm64": ["GLIBC_2.2.5", "GLIBC_2.17"]}
    )
    code, manifest = run(tmp_path / "out2", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    item = by_name(manifest)[f"guardtrellis-{VERSION}-linux-arm64.tar.gz"]
    assert validator(item, "glibc-floor")["result"] == "passed"
    assert code == 0


def test_the_glibc_floor_is_the_manylinux_builds(tmp_path):
    script = (ROOT / "packaging" / "binary" / "build-manylinux.sh").read_text()
    floor = re.search(r"--max-glibc (\d+)\.(\d+)", script)
    assert floor and tuple(map(int, floor.groups())) == dr.GLIBC_FLOOR


def test_the_hosts_prebuilt_archive_runs_the_conformance_suite(tmp_path, host_archive):
    target, archive = host_archive
    prebuilt = fake_prebuilt(tmp_path / "prebuilt", [target])
    code, manifest = run(
        tmp_path / "out", "--skip", "pypi", "--skip", "vsix", "--skip", "arms", "--skip",
        "render", "--prebuilt", str(prebuilt),
    )  # fmt: skip
    host = by_name(manifest)[archive]
    assert validator(host, "conformance")["result"] == "failed"  # a fake binary cannot pass
    assert code == 1


def test_conformance_skips_and_failures_are_problems(tmp_path):
    report = tmp_path / "c.json"
    for counts, bad in (
        ({"passed": 98, "failed": 0, "skipped": 0}, False),
        ({"passed": 97, "failed": 0, "skipped": 1}, True),
        ({"passed": 97, "failed": 1, "skipped": 0}, True),
        ({"passed": 0, "failed": 0, "skipped": 0}, True),
    ):
        report.write_text(json.dumps({"counts": counts}))
        assert bool(dr._conformance_problems(report)) is bad, counts


# --- B2: install.ps1 is parsed, never run ---------------------------------------------------------


def fake_tool(tmp_path: Path, monkeypatch, name: str, body: str) -> Path:
    directory = tmp_path / "bin"
    directory.mkdir(exist_ok=True)
    script = directory / name
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ.get('PATH', '')}")
    return script


def test_the_ps1_check_passes_the_path_only_through_the_environment(tmp_path, monkeypatch):
    record = tmp_path / "pwsh-call.json"
    fake_tool(
        tmp_path,
        monkeypatch,
        "pwsh",
        f'python3 -c \'import json, os, sys; json.dump({{"argv": sys.argv[1:], '
        f'"path": os.environ.get("GT_PS1_PATH")}}, open("{record}", "w"))\' "$@"\n'
        "echo parsed\n",
    )
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER)
    call = json.loads(record.read_text())
    checker = str(RELEASE / "parse_ps1.ps1")
    assert call["argv"] == ["-NoProfile", "-NonInteractive", "-File", checker]
    assert call["path"].endswith("install.ps1")
    assert not any("install.ps1" in arg for arg in call["argv"])
    item = by_name(manifest)["install.ps1"]
    assert validator(item, "syntax")["result"] == "passed"


def test_the_ps1_checker_only_parses():
    text = (RELEASE / "parse_ps1.ps1").read_text()
    assert "[System.Management.Automation.Language.Parser]::ParseFile($path" in text
    assert "$env:GT_PS1_PATH" in text
    lowered = text.lower()
    for runs in ("invoke-expression", "iex ", "& $path", ". $path", "start-process", "$args"):
        assert runs not in lowered, runs


def _real_pwsh() -> str:
    found = shutil.which("pwsh")
    if found is None:
        if os.environ.get("GT_REQUIRE_TOOLS"):
            pytest.fail("pwsh is not installed (GT_REQUIRE_TOOLS is set)")
        pytest.skip("PowerShell (pwsh) is not installed here")
    return found


def test_with_real_pwsh_a_script_is_parsed_and_never_run(tmp_path):
    _real_pwsh()
    marker = tmp_path / "ran.txt"
    good = tmp_path / "good.ps1"
    good.write_text(f"Set-Content -Path '{marker}' -Value 'ran'\nexit 0\n")
    broken = tmp_path / "broken.ps1"
    broken.write_text(f"Set-Content -Path '{marker}' -Value 'ran'\nfunction {{\n")
    dry = dr.DryRun(dr.Options(out=dr.prepare_out(tmp_path / "out")))
    for script, expected in ((good, "passed"), (broken, "failed")):
        item = dr.Artifact(script.name, "install-script", ("github-release",), built=True)
        dry.parse_ps1(item, script)
        assert validator(item.as_json(), "syntax")["result"] == expected, item.checks
        assert not marker.exists(), "the checker ran the script"


# --- S2: package manager manifests carry this release's archives --------------------------------


def plain_root(tmp_path: Path, *, zero_homebrew: bool = False) -> Path:
    """A repository with what the render stage reads."""
    root = tmp_path / "plain"
    for part in ("packaging", "install", "arms"):  # render.py renders the arms' templates too
        if (ROOT / part).is_dir():
            ignore = shutil.ignore_patterns("__pycache__", "node_modules", "out")
            shutil.copytree(ROOT / part, root / part, ignore=ignore)
    (root / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts" / "check_version.py", root / "scripts" / "check_version.py")
    shutil.copy2(ROOT / "VERSION", root / "VERSION")
    _write(
        root / "sdk" / "pyproject.toml",
        f'[project]\nname = "guardtrellis"\nversion = "{VERSION}"\n',
    )
    if zero_homebrew:
        render = root / "packaging" / "render.py"
        text = render.read_text()
        planted = text.replace(
            "f'      sha256 \"{release.sha256(name)}\"'", 'f\'      sha256 "{"0" * 64}"\''
        )
        assert planted != text
        render.write_text(planted)
    return root


def test_package_manager_hashes_must_match_the_archives(tmp_path, monkeypatch):
    passing_conformance(monkeypatch)
    prebuilt = fake_prebuilt(tmp_path / "prebuilt")
    root = plain_root(tmp_path, zero_homebrew=True)
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt), root=root)
    items = by_name(manifest)
    check = validator(items["guardtrellis.rb"], "package-hashes")
    assert check["result"] == "failed" and "all-zero" in check["detail"], check
    assert validator(items["guardtrellis.json"], "package-hashes")["result"] == "passed"
    assert code == 1


# --- N8, N11: guards that must not be silent ---------------------------------------------------


def test_claude_validate_exiting_0_without_its_verdict_fails(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "claude", "echo 'plugin.json: name: Required'\nexit 0\n")
    code, manifest = run(tmp_path / "out", *ARMS_ONLY, root=arms_root(tmp_path))
    assert (
        validator(by_name(manifest)[CLAUDE_BUNDLE], "claude-plugin-validate")["result"] == "failed"
    )
    assert code == 1


def test_security_md_placeholders_are_owner_items(tmp_path):
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER)
    security = (ROOT / "SECURITY.md").read_text()
    open_items = any(item in security for item in dr.SECURITY_PLACEHOLDERS)
    assert open_items == any("SECURITY.md" in blocker for blocker in manifest["blockers"])


# --- review 2: the trusted root, using lines, inherited failures, local builds ------------------

SIGSTORE_ROOT = '{"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n'


@pytest.mark.parametrize(
    "content",
    [
        '{"guardtrellis_dry_run": "STAND-IN: not a Sigstore trusted root"}\n',
        '{"mediaType": "application/vnd.dev.sigstore.trustedroot+json", "note": "stand-in"}\n',
        '{"mediaType": "application/json"}\n',
        SIGSTORE_ROOT + "{}\n",
    ],
    ids=["the-dry-runs-own-stand-in", "stand-in-text", "another-media-type", "one-bad-line"],
)
def test_a_trusted_root_that_is_not_sigstores_is_refused_never_published(
    tmp_path, monkeypatch, content
):
    passing_conformance(monkeypatch)
    prebuilt = fake_prebuilt(tmp_path / "prebuilt")
    root_file = tmp_path / "trusted_root.jsonl"
    root_file.write_text(content)
    code, manifest = run(
        tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt), "--trusted-root",
        str(root_file),
    )  # fmt: skip
    items = by_name(manifest)
    root = items["trusted_root.jsonl"]
    assert validator(root, "trusted-root")["result"] == "failed" and root["result"] == "failed"
    assert not (tmp_path / "out" / "assets" / "trusted_root.jsonl").exists()
    install = items["install.sh"]
    assert install["result"] == "stand-in"
    text = (tmp_path / "out" / install["path"]).read_text()
    assert "'STAND-IN:trusted_root.jsonl' # @rendered trusted-root" in text
    assert dr.checks.sha256_file(root_file) not in text
    assert code == 1


def test_a_stand_in_trusted_root_from_prebuilt_is_refused_too(tmp_path, monkeypatch):
    passing_conformance(monkeypatch)
    prebuilt = fake_prebuilt(tmp_path / "prebuilt")
    first, _ = run(tmp_path / "first", *ALL_BUT_RENDER)
    shutil.copy2(
        tmp_path / "first" / "work" / "trusted_root.jsonl.stand-in", prebuilt / "trusted_root.jsonl"
    )
    code, manifest = run(tmp_path / "out", *ALL_BUT_RENDER, "--prebuilt", str(prebuilt))
    root = by_name(manifest)["trusted_root.jsonl"]
    assert root["result"] == "failed" and root["origin"] == "prebuilt"
    assert code == 1


def test_a_using_module_line_is_refused_before_pwsh_parses_anything(tmp_path):
    script = tmp_path / "x.ps1"
    script.write_text("using module ./evil.psm1\nWrite-Output hi\n")
    dry = dr.DryRun(dr.Options(out=dr.prepare_out(tmp_path / "out")))
    item = dr.Artifact(script.name, "install-script", ("github-release",), built=True)
    dry.parse_ps1(item, script)
    check = validator(item.as_json(), "syntax")
    assert check["result"] == "failed" and "using module" in check["detail"]
    clean = tmp_path / "y.ps1"
    clean.write_text('$code = @"\nusing System;\n"@\nWrite-Output hi\n')
    assert not dr._PS_LOADS.search(clean.read_text())


def test_a_vsix_is_no_better_than_the_archive_it_bundles():
    archive = dr.Artifact("a.tar.gz", "binary-archive", ("github-release",), built=True)
    archive.check("version", "passed")
    archive.check("build-manifest", "passed")
    archive.check("glibc-floor", "failed", "needs GLIBC_2.35")
    vsix = dr.Artifact("a.vsix", "vsix", ("open-vsx",), built=True)
    dr.DryRun.inherit_archive(vsix, archive)
    assert vsix.result == "failed" and "glibc-floor" in vsix.checks[-1].detail
    archive.checks[-1] = dr.Check("glibc-floor", "not run", "local build")
    vsix = dr.Artifact("a.vsix", "vsix", ("open-vsx",), built=True)
    dr.DryRun.inherit_archive(vsix, archive)
    assert vsix.result == "not run"


def test_a_local_build_never_lets_the_run_pass(tmp_path):
    dry = dr.DryRun(dr.Options(out=dr.prepare_out(tmp_path / "out")))
    item = dr.Artifact("a.tar.gz", "binary-archive", ("github-release",), built=True)
    item.origin = dr.LOCAL_BUILD
    item.check("version", "passed")
    dry.add(item)
    manifest = dry.manifest()
    assert item.result == "passed" and manifest["result"] == "incomplete"
