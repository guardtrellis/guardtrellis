"""Every manifest and config template an arm ships passes its host's schema (vendored in
tests/arms/schemas/, see SOURCES.json), and Claude Code's own validator where it is installed.
Each check fails on a planted violation."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import gt_arms
import pytest
from armsutil import skip_or_fail

ROOT = gt_arms.ROOT
ARMS = gt_arms.ARMS
SCHEMAS = Path(__file__).resolve().parent / "schemas"

try:
    from jsonschema import Draft7Validator
except ImportError:  # pragma: no cover - the SDK's dev environment has it
    Draft7Validator = None  # type: ignore[assignment,misc]


def _load_json(relative: str) -> Any:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def _workflow(relative: str) -> Any:
    try:
        import yaml
    except ImportError:
        skip_or_fail("PyYAML is not installed")
    data = yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))
    if True in data:  # YAML 1.1 reads the key `on` as true
        data["on"] = data.pop(True)
    return data


def _codex_hooks(relative: str) -> Any:
    return {"hooks": tomllib.loads((ROOT / relative).read_text(encoding="utf-8"))["hooks"]}


# (file, schema, loader): every manifest and config template the arms ship.
CC, CP, CU = "arms/claude-code", "arms/copilot/templates/.github", "arms/cursor"
ROOT_MARKETPLACE = ".claude-plugin/marketplace.json"
CASES = [
    (ROOT_MARKETPLACE, "claude-code-marketplace.json", _load_json),
    (f"{CC}/plugin/.claude-plugin/plugin.json", "claude-code-plugin-manifest.json", _load_json),
    (f"{CC}/.claude-plugin/marketplace.json", "claude-code-marketplace.json", _load_json),
    # A plugin's hooks/hooks.json wraps the same event map settings.json holds under "hooks".
    (f"{CC}/plugin/hooks/hooks.json", "claude-code-settings.json", _load_json),
    (f"{CC}/managed/managed-settings.json", "claude-code-settings.json", _load_json),
    (f"{CC}/managed/managed-settings.plugin.json", "claude-code-settings.json", _load_json),
    ("arms/codex/managed/requirements.toml", "codex-hooks.json", _codex_hooks),
    (f"{CP}/hooks/guardtrellis.json", "copilot-hooks.schema.json", _load_json),
    (f"{CP}/workflows/copilot-setup-steps.yml", "github-workflow.json", _workflow),
    (f"{CU}/plugin/.cursor-plugin/plugin.json", "cursor-plugin.schema.json", _load_json),
    (f"{CU}/.cursor-plugin/marketplace.json", "cursor-marketplace.schema.json", _load_json),
    (f"{CU}/plugin/hooks/hooks.json", "cursor-hooks.schema.json", _load_json),
    (f"{CU}/managed/hooks.json", "cursor-hooks.schema.json", _load_json),
]


def errors(schema: str, instance: Any) -> list[str]:
    if Draft7Validator is None:
        skip_or_fail("jsonschema is not installed")
    loaded = json.loads((SCHEMAS / schema).read_text(encoding="utf-8"))
    return [error.message for error in Draft7Validator(loaded).iter_errors(instance)]


@pytest.mark.parametrize("relative,schema,load", CASES, ids=[c[0] for c in CASES])
def test_every_manifest_passes_its_hosts_schema(relative, schema, load):
    assert errors(schema, load(relative)) == []


def _break(relative: str, data: Any) -> Any:
    """``data`` with one mistake the host would reject."""
    broken = copy.deepcopy(data)
    if "claude-plugin/plugin.json" in relative:
        broken["author"] = "GuardTrellis"  # an object with a name
    elif "claude-plugin/marketplace.json" in relative:
        del broken["owner"]
    elif relative.endswith("managed-settings.plugin.json"):
        broken["enabledPlugins"] = "guardtrellis@guardtrellis"
    elif "claude-code" in relative:
        first = next(iter(broken["hooks"].values()))[0]["hooks"][0]
        first["onFailure"] = "sometimes"
    elif "codex" in relative:
        next(iter(broken["hooks"].values()))[0]["hooks"][0]["timeout"] = "30"
    elif relative.endswith("copilot-setup-steps.yml"):
        broken["jobs"]["copilot-setup-steps"]["runs-on"] = 7
    elif "copilot" in relative:
        broken["version"] = 2
    elif "cursor-plugin/plugin.json" in relative:
        broken["name"] = "GuardTrellis Cursor"
    elif "cursor-plugin/marketplace.json" in relative:
        broken["plugins"][0]["source"] = "../outside"
    else:
        next(iter(broken["hooks"].values()))[0]["failClosed"] = "yes"
    return broken


@pytest.mark.parametrize("relative,schema,load", CASES, ids=[c[0] for c in CASES])
def test_a_planted_mistake_fails_the_schema(relative, schema, load):
    assert errors(schema, _break(relative, load(relative)))


def test_the_managed_plugin_snippet_fetches_this_marketplace_at_the_release_tag():
    """Review 1, S4: the snippet's ref is the release's tag, which packaging/render.py fills
    (v@VERSION@), and its path is the marketplace this arm ships."""
    data = _load_json("arms/claude-code/managed/managed-settings.plugin.json")
    source = data["extraKnownMarketplaces"]["guardtrellis"]["source"]
    assert source == {
        "source": "github",
        "repo": "guardtrellis/guardtrellis",
        "ref": "v@VERSION@",
        "path": ROOT_MARKETPLACE,
    }
    market = _load_json(source["path"])
    local = _load_json(f"{CC}/.claude-plugin/marketplace.json")
    assert market["name"] == local["name"] == "guardtrellis"
    assert market["owner"] == local["owner"]
    assert market["description"] == local["description"]
    (entry,) = market["plugins"]
    (local_entry,) = local["plugins"]
    assert entry["name"] == local_entry["name"] == "guardtrellis"
    manifest = _load_json(f"{CC}/plugin/.claude-plugin/plugin.json")
    assert entry["description"] == local_entry["description"] == manifest["description"]
    assert entry["source"] == f"./{CC}/plugin"
    assert local_entry["source"] == "./plugin"
    assert data["enabledPlugins"] == {f"{entry['name']}@{market['name']}": True}


def test_the_copilot_schema_rejects_unknown_keys_on_a_command_hook():
    """Review 1, N7: a command hook with a key the docs do not list fails."""
    data = _load_json(f"{CP}/hooks/guardtrellis.json")
    data["hooks"]["preToolUse"][0]["bashh"] = "typo"
    assert errors("copilot-hooks.schema.json", data)


def test_vendored_schemas_are_the_recorded_copies():
    sources = json.loads((SCHEMAS / "SOURCES.json").read_text(encoding="utf-8"))["schemas"]
    assert sorted(sources) == sorted(
        p.name for p in SCHEMAS.glob("*.json") if p.name != "SOURCES.json"
    )
    for name, source in sources.items():
        if source.get("transcribed"):
            assert "Transcribed by hand" in json.loads((SCHEMAS / name).read_text())["$comment"]
        else:
            digest = hashlib.sha256((SCHEMAS / name).read_bytes()).hexdigest()
            assert digest == source["sha256"], name


@pytest.mark.parametrize(
    "marketplace,plugin_dir",
    [
        (ROOT_MARKETPLACE, ".claude-plugin"),
        ("arms/claude-code/.claude-plugin/marketplace.json", ".claude-plugin"),
        ("arms/cursor/.cursor-plugin/marketplace.json", ".cursor-plugin"),
    ],
)
def test_marketplace_entries_resolve_to_the_plugin_with_the_same_name(marketplace, plugin_dir):
    data = _load_json(marketplace)
    root = (ROOT / marketplace).parent.parent
    for entry in data["plugins"]:
        source = entry["source"]
        assert source.startswith("./") and ".." not in source
        manifest = json.loads((root / source / plugin_dir / "plugin.json").read_text())
        assert manifest["name"] == entry["name"]
        assert "guardtrellis" in entry["name"]  # how install and doctor recognise the plugin


def test_claude_directory_icon_bundles_the_sdk_logo():
    manifest = _load_json(f"{CC}/plugin/.claude-plugin/plugin.json")
    assert manifest["icon"] == "./assets/icon.png"
    icon = ROOT / CC / "plugin" / manifest["icon"]
    assert not icon.is_symlink()
    assert icon.read_bytes() == (ROOT / "sdk/docs/assets/guardtrellis-logo.png").read_bytes()


def test_every_path_a_plugin_manifest_names_exists_inside_the_plugin():
    project_licence = (ROOT / "LICENSE").read_text(encoding="utf-8").strip()
    for manifest in (
        ARMS / "claude-code/plugin/.claude-plugin/plugin.json",
        ARMS / "cursor/plugin/.cursor-plugin/plugin.json",
    ):
        plugin = manifest.parent.parent
        data = json.loads(manifest.read_text())
        for key in ("logo", "commands", "hooks", "icon"):
            if isinstance(data.get(key), str):
                target = (plugin / data[key]).resolve()
                assert target.is_relative_to(plugin.resolve()) and target.exists(), (manifest, key)
        assert (plugin / "README.md").is_file()
        assert (plugin / "hooks" / "hooks.json").is_file()
        # A plugin can be installed without the rest of the repository.
        licence = plugin / "LICENSE"
        assert data["license"] == "Apache-2.0"
        assert licence.is_file() and not licence.is_symlink()
        assert licence.read_text(encoding="utf-8").strip() == project_licence


def _claude_install(home: Path, marketplace: str, plugin: str) -> Path:
    """The arm's plugin laid out as `claude plugin install <plugin>@<marketplace>` leaves it
    (a copy in the plugin cache, installed_plugins.json, enabledPlugins)."""
    cache = home / ".claude" / "plugins" / "cache" / marketplace / plugin / gt_arms.VERSION
    shutil.copytree(ARMS / "claude-code" / "plugin", cache)
    record = {"scope": "user", "installPath": str(cache), "version": gt_arms.VERSION}
    installed = {"version": 2, "plugins": {f"{plugin}@{marketplace}": [record]}}
    (home / ".claude" / "plugins" / "installed_plugins.json").write_text(json.dumps(installed))
    settings = {"enabledPlugins": {f"{plugin}@{marketplace}": True}}
    (home / ".claude" / "settings.json").write_text(json.dumps(settings))
    return cache


def _stable(isolate: dict[str, str]) -> None:
    binary = Path(isolate["XDG_DATA_HOME"]) / "guardtrellis" / "bin" / "guardtrellis"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)


def test_the_shipped_claude_code_plugin_is_a_working_route(tmp_path, isolate):
    """The plugin and marketplace the arm ships are what the SDK recognises as GuardTrellis's
    working plugin route (cli/_plugins.py: its id, manifest and hooks)."""
    from guardtrellis.cli import _hostconfig as hc
    from guardtrellis.cli import _plugins

    plugin = _load_json("arms/claude-code/plugin/.claude-plugin/plugin.json")["name"]
    market = _load_json("arms/claude-code/.claude-plugin/marketplace.json")["name"]
    home = Path(isolate["HOME"])
    _stable(isolate)
    cache = _claude_install(home, market, plugin)
    loc = hc.Locations(home, tmp_path / "project", "linux")
    assert [(p.path, p.protects, p.warnings) for p in _plugins.find("claude-code", loc)] == [
        (cache, True, [])
    ]


def test_the_shipped_cursor_plugin_is_a_working_route(tmp_path, isolate):
    from guardtrellis.cli import _hostconfig as hc
    from guardtrellis.cli import _plugins

    home = Path(isolate["HOME"])
    _stable(isolate)
    folder = home / ".cursor" / "plugins" / "local" / "any-name"
    shutil.copytree(ARMS / "cursor" / "plugin", folder)
    loc = hc.Locations(home, tmp_path / "project", "linux")
    assert [(p.path, p.protects) for p in _plugins.find("cursor", loc)] == [(folder, True)]


# --- Claude Code's own validator ------------------------------------------------------------


def _claude() -> str:
    found = shutil.which("claude")
    if found is None:
        if os.environ.get("GT_REQUIRE_HOST_CLIS"):
            pytest.fail("claude is not installed (GT_REQUIRE_HOST_CLIS is set)")
        pytest.skip("Claude Code is not installed: `claude plugin validate` cannot run here")
    return found


def _validate(target: Path, isolate: dict[str, str]) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **isolate}
    env.update(DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1", DISABLE_ERROR_REPORTING="1")
    return subprocess.run(
        [_claude(), "plugin", "validate", "--strict", str(target)],
        env=env,
        cwd=isolate["HOME"],
        capture_output=True,
        check=False,
        text=True,
        timeout=180,
        stdin=subprocess.DEVNULL,
    )


@pytest.mark.parametrize("target", [f"{CC}/plugin", CC, "."])
def test_claude_code_validates_the_plugin_and_marketplace_strictly(target, isolate):
    result = _validate(ROOT / target, isolate)
    assert result.returncode == 0 and "Validation passed" in result.stdout, result.stdout[-2000:]


def test_claude_code_validator_rejects_a_planted_mistake(tmp_path, isolate):
    plugin = tmp_path / "plugin"
    shutil.copytree(ARMS / "claude-code" / "plugin", plugin)
    manifest = plugin / ".claude-plugin" / "plugin.json"
    data = json.loads(manifest.read_text())
    data["hooks"] = "hooks/missing.json"  # not ./-prefixed, and missing
    manifest.write_text(json.dumps(data))
    assert _validate(plugin, isolate).returncode != 0
