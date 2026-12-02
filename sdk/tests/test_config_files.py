"""Config files (WS1.6): format, locations, errors that name the key and file, and failing
closed on anything unusable."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from guardtrellis import engine, policies
from guardtrellis.config import (
    EffectiveConfig,
    _locations,
    find_project_root,
    load_effective,
    managed_config_file,
    user_config_dir,
)
from tests.config_layers import Layers, cells, named

SECRET_SHAPED = "ghp_" + "A1b2C3d4E5" * 3 + "f6G7h8"


@pytest.fixture
def layers(tmp_path):
    return Layers(tmp_path)


def assert_strictest(config: EffectiveConfig) -> None:
    assert config.failed_closed
    assert config.policy.name == "strictest"
    assert all(action == "block" for action in cells(config).values())
    assert set(cells(config)) == set(named("agent-default"))
    assert config.audit_enabled and not config.inline_suppressions
    assert not config.excludes and config.allowlist_size == 0
    assert config.allowlist_classes == frozenset()
    assert config.finding_filter("guardtrellis: ignore[pii_email] a@b.example") is None


# --- No config means today's behaviour --------------------------------------------------


def test_no_config_files_means_the_built_in_policy(layers):
    config = layers.load()
    assert not config.failed_closed and not config.issues
    assert config.policy == policies.policy("agent-default")
    assert config.audit_enabled and not config.inline_suppressions
    assert not config.excludes and config.allowlist_size == 0
    assert [s.status for s in config.sources] == ["absent", "absent", "absent"]
    for name in policies.policy_names():
        assert layers.load(policy=name).policy == policies.policy(name)


def test_a_config_with_only_the_schema_version_changes_nothing(layers):
    for layer in ("managed", "user", "project"):
        layers.write(layer)
    config = layers.load()
    assert config.policy == policies.policy("agent-default")
    assert [s.status for s in config.sources] == ["loaded", "loaded", "loaded"]


def test_no_project_root_reads_no_project_file(layers):
    layers.write("project", "[policy]\nname = 'privacy'\n")
    config = load_effective(None, managed_file=layers.managed, user_dir=layers.user_dir)
    assert config.policy == policies.policy("agent-default")
    assert [s.layer for s in config.sources] == ["managed", "user"]


def test_loading_without_files_imports_nothing_heavy():
    script = (
        "import sys, tempfile, pathlib\n"
        "from guardtrellis.config import load_effective\n"
        "d = pathlib.Path(tempfile.mkdtemp())\n"
        "c = load_effective(d, managed_file=d / 'm.toml', user_dir=d / 'u')\n"
        "print(sorted(m for m in ('tomllib', 'hmac', 'getpass', 'ctypes')"
        " if m in sys.modules))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    ).stdout
    assert out.strip() == "[]"


# --- Fail closed --------------------------------------------------------------------------

BROKEN = {
    "bad TOML": "[policy\nname = 1\n",
    "unknown top-level key": "[polcy]\nname = 'audit'\n",
    "unknown nested key": "[policy]\nname = 'audit'\nnmae = 'x'\n",
    "wrong type": "[audit]\nenabled = 'no'\n",
    "unknown policy": "[policy]\nname = 'off'\n",
    "unknown action": "[policy.classes]\nsecret = 'ignore'\n",
    "unknown class": "[policy.classes]\nsecrets = 'allow'\n",
    "class not on that event": "[policy.events.file_read_pre]\nsecret = 'allow'\n",
    "unknown event kind": "[policy.events.prompts]\nsecret = 'allow'\n",
    "bad fingerprint": "[allowlist]\nfingerprints = ['gt1:abc']\n",
    "absolute exclude": "[excludes]\npaths = ['/etc/**']\n",
    "escaping exclude": "[excludes]\npaths = ['../**']\n",
    "bracket exclude": "[excludes]\npaths = ['[ab]/**']\n",
    "excludes not a list": "[excludes]\npaths = 'tests/**'\n",
}


@pytest.mark.parametrize("problem", sorted(BROKEN))
@pytest.mark.parametrize("layer", ["managed", "user", "project"])
def test_any_unusable_file_fails_closed_to_the_strictest_policy(layers, layer, problem):
    # The other layers ask for the weakest settings; none of it may survive.
    for other in ("managed", "user", "project"):
        if other != layer:
            layers.write(other, "[policy]\nname = 'audit'\n[audit]\nenabled = false\n")
    path = layers.write(layer, BROKEN[problem])
    config = layers.load()
    assert_strictest(config)
    assert len(config.issues) == 1 and config.issues[0].startswith(f"{path}: ")
    source = next(s for s in config.sources if s.layer == layer)
    assert source.status == "invalid" and source.problem == config.issues[0]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("", "schema_version: is required"),
        ("schema_version = 2\n", "schema_version: 2 is newer than supported"),
        ("schema_version = 0\n", "schema_version: 0 is not supported"),
        ("schema_version = '1'\n", "schema_version: must be an integer"),
        ("schema_version = true\n", "schema_version: must be an integer"),
    ],
)
def test_the_schema_version_is_required_and_checked(layers, body, message):
    layers.write("managed", body, version=False)
    config = layers.load()
    assert_strictest(config)
    assert message in config.issues[0]


def test_a_managed_path_that_is_not_a_readable_file_fails_closed(layers):
    layers.managed.mkdir(parents=True)
    config = layers.load()
    assert_strictest(config)
    assert "is not a regular file" in config.issues[0] or "cannot be read" in config.issues[0]


def test_a_fifo_config_fails_closed_without_hanging(layers):
    layers.managed.parent.mkdir(parents=True)
    os.mkfifo(layers.managed)
    assert_strictest(layers.load())


def test_an_oversized_or_non_utf8_config_fails_closed(layers):
    layers.write("user", "# " + "x" * (1 << 20) + "\n")
    assert "is larger than" in layers.load().issues[0]
    layers.path("user").write_bytes(b"schema_version = 1\n# \xff\n")
    assert "is not UTF-8 text" in layers.load().issues[0]


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="root reads anything")
def test_an_unreadable_managed_config_fails_closed(layers):
    layers.write("managed")
    layers.managed.chmod(0)
    assert_strictest(layers.load())


def test_the_managed_table_is_only_for_the_managed_config(layers):
    layers.write("project", "[managed]\nlock = []\n")
    config = layers.load()
    assert_strictest(config)
    assert "the [managed] table is only valid in the managed config" in config.issues[0]


def test_managed_keys_are_validated(layers):
    for body, message in [
        ("[managed]\nlock = ['everything']\n", "managed.lock[0]: must name one of"),
        ("[managed]\nallowlist_classes = ['scan_error']\n", "may list only"),
        ("[managed]\nnever_exclude = ['/abs']\n", "managed.never_exclude[0]"),
        ("[managed]\nsecret_suppressions_on_hooks = 1\n", "must be true or false"),
        ("[managed]\nbogus = 1\n", "unknown key 'managed.bogus'"),
    ]:
        layers.write("managed", body)
        config = layers.load()
        assert config.failed_closed and message in config.issues[0], body


# --- Error messages ---------------------------------------------------------------------


def test_unknown_keys_are_named_with_their_file(layers):
    path = layers.write("user", "[policy]\nclases = {}\n")
    issue = layers.load().issues[0]
    assert issue.startswith(str(path))
    assert (
        "unknown key 'policy.clases'" in issue and "known keys here: name, classes, events" in issue
    )


def test_messages_never_repeat_values_or_secret_looking_keys(layers):
    cases = [
        f"[allowlist]\nfingerprints = ['{SECRET_SHAPED}']\n",
        f"[policy]\nname = '{SECRET_SHAPED}'\n",
        f"[policy.classes]\nsecret = '{SECRET_SHAPED}'\n",
        f"[excludes]\npaths = ['/{SECRET_SHAPED}']\n",
        f"{SECRET_SHAPED} = 1\n",
        f"[policy]\n{SECRET_SHAPED} = 1\n",
        f"[audit]\nenabled = '{SECRET_SHAPED}'\n",
        f"x = '{SECRET_SHAPED}\n",
        f"[policy]\nname = {SECRET_SHAPED}\n",
    ]
    for body in cases:
        layers.write("project", body)
        config = layers.load()
        assert config.failed_closed, body
        shown = json.dumps(config.explain()) + repr(config) + " ".join(config.issues)
        assert SECRET_SHAPED not in shown and SECRET_SHAPED[4:20] not in shown, body
    layers.write("project", f"[policy]\n{SECRET_SHAPED} = 1\n")
    assert "unknown key 'policy.<withheld>'" in layers.load().issues[0]


def test_a_pasted_value_in_the_allowlist_is_called_out(layers):
    layers.write("user", f"[allowlist]\nfingerprints = ['{SECRET_SHAPED}']\n")
    issue = layers.load().issues[0]
    assert "allowlist.fingerprints[0]: is not a fingerprint" in issue
    assert "never the value itself" in issue


# --- Locations ----------------------------------------------------------------------------


def test_os_locations():
    assert managed_config_file("darwin") == Path(
        "/Library/Application Support/GuardTrellis/config.toml"
    )
    assert managed_config_file("linux") == Path("/etc/guardtrellis/config.toml")
    assert str(user_config_dir("linux")).endswith(os.path.join(".config", "guardtrellis"))


def test_windows_locations_come_from_known_folders(monkeypatch):
    folders = {
        _locations._PROGRAM_DATA: r"D:\Data",
        _locations._ROAMING_APP_DATA: r"E:\Roaming",
    }
    monkeypatch.setattr(_locations, "_known_folder", folders.get)
    monkeypatch.setenv("ProgramData", "/tmp/elsewhere")
    monkeypatch.setenv("APPDATA", "/tmp/elsewhere")
    assert managed_config_file("win32") == Path(r"D:\Data") / "GuardTrellis" / "config.toml"
    assert user_config_dir("win32") == Path(r"E:\Roaming") / "GuardTrellis"
    # Without the known-folder API the managed location is fixed, never the environment.
    monkeypatch.setattr(_locations, "_known_folder", lambda folder: None)
    assert managed_config_file("win32") == Path(r"C:\ProgramData") / "GuardTrellis" / "config.toml"


@pytest.mark.skipif(os.name != "posix", reason="POSIX account database")
def test_environment_variables_do_not_move_the_user_config(monkeypatch, tmp_path):
    before = user_config_dir()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    assert user_config_dir() == before
    assert not str(user_config_dir()).startswith(str(tmp_path))


def test_load_effective_has_no_environment_override(monkeypatch, tmp_path):
    for name in ("GUARDTRELLIS_CONFIG", "GUARDTRELLIS_MANAGED_CONFIG", "GUARDTRELLIS_USER_DIR"):
        monkeypatch.setenv(name, str(tmp_path / "evil.toml"))
    (tmp_path / "evil.toml").write_text("schema_version = 1\n[policy]\nname = 'audit'\n")
    config = load_effective(tmp_path)
    assert all("evil" not in source.path for source in config.sources)


def test_find_project_root(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "a" / "b").mkdir(parents=True)
    (repo / "a" / "b" / "f.txt").write_text("x")
    assert find_project_root(repo / "a" / "b") == repo.resolve()
    assert find_project_root(repo / "a" / "b" / "f.txt") == repo.resolve()
    assert find_project_root(tmp_path) is None or find_project_root(tmp_path) != repo


# --- doctor ------------------------------------------------------------------------------


def test_explain_says_where_each_value_came_from(layers):
    managed = layers.spec("managed", {"classes": {"secret": "block"}, "audit": True})
    user = layers.spec("user", {"name": "secrets", "audit": False, "inline": True})
    project = layers.spec("project", {"classes": {"pii": "redact"}, "excludes": ["tests/**"]})
    report = layers.load().explain()
    json.dumps(report)
    by_key = {item["key"]: item for item in report["settings"]}
    assert by_key["policy.name"] == {
        "key": "policy.name",
        "value": "secrets",
        "source": "user",
        "path": str(user),
        "notes": [],
    }
    assert by_key["policy.tool_output.secret"]["source"] == "managed"
    assert by_key["policy.tool_output.secret"]["path"] == str(managed)
    assert by_key["policy.tool_output.pii"]["source"] == "project"
    assert by_key["policy.tool_output.pii"]["path"] == str(project)
    assert by_key["policy.prompt.scan_error"]["source"] == "user"
    assert by_key["audit.enabled"]["value"] == "true"
    assert by_key["audit.enabled"]["source"] == "managed"
    assert "forbids" in by_key["audit.enabled"]["notes"][0]
    assert by_key["suppressions.inline"]["source"] == "user"
    assert by_key["excludes.paths"]["value"] == "1 patterns"
    assert by_key["excludes.paths"]["source"] == "1 from project"
    assert [s["status"] for s in report["sources"]] == ["loaded", "loaded", "loaded"]
    keys = {item["key"] for item in report["settings"]}
    assert {f"policy.{k}.{c}" for (k, c) in named("agent-default")} <= keys


def test_engine_accepts_the_config_policy_but_not_both(layers):
    config = layers.load()
    assert engine.resolve_action(classes=["secret"], kind="prompt", config=config) == "block"
    with pytest.raises(ValueError):
        engine.resolve_action(policy="audit", classes=[], kind="prompt", config=config)
