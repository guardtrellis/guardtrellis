"""GuardTrellis's plugins as an install route (WS2 review 1, B2): a plugin counts only when it
is GuardTrellis's by its manifest, runs exactly GuardTrellis's hooks (failing closed), and the
host's settings let it run. Otherwise doctor reports it (exit 1) and install proceeds with a
note. Folders merely named guardtrellis* never count, and Codex has no plugin route."""

from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from pluginutil import (
    PREVIEW_HOOKS,
    PREVIEW_MANIFEST,
    claude_plugin,
    cursor_plugin,
    settings,
    stable_binary,
)

from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import _plugins, doctor
from guardtrellis.cli import install as ins
from guardtrellis.cli._hostconfig import Locations, Refused


@pytest.fixture
def loc(tmp_path: Path, isolate: dict[str, str]) -> Locations:
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    return Locations(
        home=Path(isolate["HOME"]),
        project=project,
        platform="linux",
        managed_root=tmp_path / "root",
        admin_uid=getattr(os, "getuid", lambda: 0)(),
    )


@pytest.fixture(autouse=True)
def posix_data_home(
    isolate: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plugins' hooks run delivery's POSIX stable path, under an XDG_DATA_HOME that must
    start with "/" (hc.portable_problem). On Windows the isolated folder is given without
    its drive ("/Users/..."), which resolves on the current drive, here tmp_path's, so
    these Linux routes are checked there too."""
    if sys.platform == "win32":
        monkeypatch.chdir(tmp_path)
        rooted = Path(isolate["XDG_DATA_HOME"]).as_posix()[len(tmp_path.drive) :]
        isolate["XDG_DATA_HOME"] = rooted
        monkeypatch.setenv("XDG_DATA_HOME", rooted)


@pytest.fixture
def binary(isolate: dict[str, str]) -> Path:
    return stable_binary(isolate)


def install(host: str, loc: Locations, tmp_path: Path) -> list[str]:
    said: list[str] = []
    ins.install(
        host, "user", loc=loc, state=tmp_path / "state", binary=["/x/guardtrellis"], out=said.append
    )
    return said


def report(host: str, loc: Locations, tmp_path: Path) -> dict[str, list[doctor.Check]]:
    found, _ = doctor.run([host], loc=loc, runner=lambda argv: None, state=tmp_path / "state")
    out: dict[str, list[doctor.Check]] = {}
    for check in found:
        out.setdefault(check.name, []).append(check)
    return out


def failing(checks: dict[str, list[doctor.Check]]) -> list[doctor.Check]:
    return [c for items in checks.values() for c in items if not (c.ok or c.info)]


# --- Claude Code ----------------------------------------------------------------------------


def test_a_working_claude_code_plugin_is_the_route(loc, binary, tmp_path):
    folder = claude_plugin(loc.home)
    [plugin] = _plugins.find("claude-code", loc)
    assert plugin.protects and plugin.warnings == [] and plugin.path == folder
    with pytest.raises(Refused, match="plugin for claude-code is already active"):
        install("claude-code", loc, tmp_path)
    checks = report("claude-code", loc, tmp_path)
    assert checks["claude-code hooks"][0].ok
    assert "provided by the GuardTrellis plugin" in checks["claude-code hooks"][0].message
    assert failing(checks) == []


def _managed(loc: Locations) -> Path:
    return hc.targets("claude-code", "managed", loc)[0].path


@pytest.mark.parametrize(
    "where,values,why",
    [
        ("project", {"enabledPlugins": {"guardtrellis@guardtrellis": False}}, "disabled"),
        ("local", {"enabledPlugins": {"guardtrellis@guardtrellis": False}}, "disabled"),
        ("user", {"enabledPlugins": {"guardtrellis@guardtrellis": False}}, "disabled"),
        ("project", {"disableAllHooks": True}, "disableAllHooks"),
        ("local", {"disableAllHooks": True}, "disableAllHooks"),
        ("user", {"disableAllHooks": True}, "disableAllHooks"),
        ("managed", {"allowManagedHooksOnly": True}, "allowManagedHooksOnly"),
        ("managed", {"enabledPlugins": {"guardtrellis@guardtrellis": False}}, "disabled"),
    ],
)
def test_settings_that_stop_the_plugin_make_it_no_route(loc, binary, tmp_path, where, values, why):
    """Review 1, B2 (a): a cloned repository's settings, the user's, or managed settings
    switch the plugin off; doctor says so and fails, and install goes ahead."""
    claude_plugin(loc.home)
    path = {
        "project": loc.project / ".claude" / "settings.json",
        "local": loc.project / ".claude" / "settings.local.json",
        "user": loc.home / ".claude" / "settings.json",
        "managed": _managed(loc),
    }[where]
    settings(path, **values)
    [plugin] = _plugins.find("claude-code", loc)
    assert not plugin.protects and why in plugin.summary()
    checks = report("claude-code", loc, tmp_path)
    assert any(why in c.message and str(path) in c.message for c in checks["claude-code plugin"])
    assert checks["claude-code hooks"][0].info  # not installed: the plugin is no route
    assert failing(checks)
    said = install("claude-code", loc, tmp_path)
    assert any(line.startswith("note: the GuardTrellis plugin") for line in said)


@pytest.mark.parametrize(
    "files,protects",
    [
        # The review's matrix against Claude Code 2.1.335 (review 2): U, P and L are the
        # user, project and project-local settings files.
        ({"user": True}, True),
        ({"user": True, "project": False}, False),
        ({"user": True, "local": False}, False),
        ({"user": True, "project": False, "local": True}, True),
        ({"user": False, "project": True}, True),
        ({"user": False, "local": True}, True),
        ({"user": True, "project": True, "local": False}, False),
        ({"user": True, "home-local": False}, True),  # ~/.claude/settings.local.json is not read
        ({}, False),  # no entry in any settings file: Claude Code runs none of its hooks (S1)
        ({"home-local": True}, False),
        ({"project": False, "local": True}, True),
        ({"local": False, "managed": True}, True),
        ({"project": True, "local": False}, False),
        # Managed settings: managed-settings.json, then managed-settings.d/*.json in
        # alphabetical order, a later file winning; hidden and non-.json files are skipped.
        ({"user": True, "managed": False, "d/10-a.json": True}, True),
        ({"user": True, "d/10-a.json": True, "d/20-b.json": False}, False),
        ({"user": True, "d/20-b.json": True, "d/10-a.json": False}, True),
        ({"user": True, "d/.hidden.json": False, "d/10-a.txt": False}, True),
        ({"user": False, "d/10-a.json": True}, True),
    ],
)
def test_enabled_plugins_follow_claude_codes_precedence(loc, binary, tmp_path, files, protects):
    claude_plugin(loc.home)
    (loc.home / ".claude" / "settings.json").write_text("{}")
    managed = _managed(loc)
    paths = {
        "managed": managed,
        "local": loc.project / ".claude" / "settings.local.json",
        "project": loc.project / ".claude" / "settings.json",
        "user": loc.home / ".claude" / "settings.json",
        "home-local": loc.home / ".claude" / "settings.local.json",
    }
    for where, enabled in files.items():
        path = paths.get(where) or managed.parent / "managed-settings.d" / where[2:]
        settings(path, enabledPlugins={"guardtrellis@guardtrellis": enabled})
    [plugin] = _plugins.find("claude-code", loc)
    assert plugin.protects is protects
    checks = report("claude-code", loc, tmp_path)
    assert bool(failing(checks)) is not protects
    if protects:
        with pytest.raises(Refused, match="already active"):
            install("claude-code", loc, tmp_path)
    else:
        said = install("claude-code", loc, tmp_path)
        assert any("is not a working route" in line for line in said)


def test_a_plugin_no_settings_file_enables_is_no_route(loc, binary, tmp_path):
    """Review 2, S1: installed (installed_plugins.json and the marketplace intact) but no
    enabledPlugins entry anywhere: Claude Code makes 0 hook calls, so doctor reports it
    (exit 1) and install goes ahead."""
    claude_plugin(loc.home)
    (loc.home / ".claude" / "settings.json").write_text('{"model": "opus"}')
    [plugin] = _plugins.find("claude-code", loc)
    assert not plugin.protects
    assert "not enabled in any settings file" in plugin.summary()
    checks = report("claude-code", loc, tmp_path)
    [problem] = checks["claude-code plugin"]
    assert "not enabled in any settings file" in problem.message
    assert problem.fix == "claude plugin enable guardtrellis@guardtrellis"
    assert checks["claude-code hooks"][0].info  # not installed: the plugin is no route
    assert doctor.main(["--host", "claude-code"]) == 1
    said = install("claude-code", loc, tmp_path)
    assert any("is not a working route" in line for line in said)


def test_settings_local_in_the_home_folder_is_not_read(loc, binary, tmp_path):
    """Review 2, N5: Claude Code does not read ~/.claude/settings.local.json, so its
    disableAllHooks or enabledPlugins false changes nothing."""
    claude_plugin(loc.home)
    settings(
        loc.home / ".claude" / "settings.local.json",
        disableAllHooks=True,
        enabledPlugins={"guardtrellis@guardtrellis": False},
    )
    [plugin] = _plugins.find("claude-code", loc)
    assert plugin.protects


def test_a_managed_drop_in_can_stop_the_plugin(loc, binary, tmp_path):
    """Review 2, N6: managed-settings.d's files are managed settings too."""
    claude_plugin(loc.home)
    folder = _managed(loc).parent / "managed-settings.d"
    settings(folder / "50-policy.json", allowManagedHooksOnly=True)
    [plugin] = _plugins.find("claude-code", loc)
    assert not plugin.protects and "allowManagedHooksOnly" in plugin.summary()
    assert str(folder / "50-policy.json") in plugin.summary()


def test_hooks_that_are_not_guardtrellis_s_make_it_no_route(loc, binary, tmp_path):
    hooks = copy.deepcopy(_plugins.plugin_hooks("claude-code"))
    del hooks["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"]  # fails open
    claude_plugin(loc.home, hooks=hooks)
    [plugin] = _plugins.find("claude-code", loc)
    assert not plugin.protects and "its hooks are not GuardTrellis's" in plugin.summary()
    assert failing(report("claude-code", loc, tmp_path))
    install("claude-code", loc, tmp_path)  # proceeds


def test_a_plugin_installed_under_our_id_but_not_ours_is_reported(loc, binary):
    claude_plugin(loc.home, manifest={"name": "guardtrellis", "author": {"name": "Someone"}})
    [plugin] = _plugins.find("claude-code", loc)
    assert not plugin.protects and "not GuardTrellis's" in plugin.summary()


def test_enabled_plugins_alone_are_no_route(loc, binary, tmp_path):
    """Settings that name the plugin, with nothing installed, run nothing."""
    settings(
        loc.home / ".claude" / "settings.json", enabledPlugins={"guardtrellis@guardtrellis": True}
    )
    assert _plugins.find("claude-code", loc) == []
    install("claude-code", loc, tmp_path)


def test_a_project_install_counts_only_in_its_project(loc, binary, tmp_path):
    claude_plugin(loc.home, scope="project", project=tmp_path / "other")
    assert _plugins.find("claude-code", loc) == []
    claude_plugin(loc.home, scope="project", project=loc.project)
    assert [p.protects for p in _plugins.find("claude-code", loc)] == [True]


def test_a_marketplace_added_from_a_folder_runs_the_plugin_in_place(loc, binary, tmp_path):
    clone = tmp_path / "clone" / "arms" / "claude-code"
    folder = claude_plugin(loc.home, in_place=clone)
    assert [(p.path, p.protects) for p in _plugins.find("claude-code", loc)] == [(folder, True)]
    edited = copy.deepcopy(_plugins.plugin_hooks("claude-code"))
    edited["hooks"].pop("PostToolUse")
    (folder / "hooks" / "hooks.json").write_text(__import__("json").dumps(edited))
    [plugin] = _plugins.find("claude-code", loc)  # the cached copy is still canonical
    assert not plugin.protects


def test_a_missing_binary_is_a_warning_on_a_working_route(loc, tmp_path):
    claude_plugin(loc.home)
    [plugin] = _plugins.find("claude-code", loc)
    assert plugin.protects and "which is missing: every action is blocked" in plugin.warnings[0][0]
    checks = report("claude-code", loc, tmp_path)
    assert checks["claude-code hooks"][0].ok
    assert not checks["claude-code plugin"][0].ok


def test_on_windows_the_plugin_route_warns(loc, binary):
    claude_plugin(loc.home)
    windows = Locations(loc.home, loc.project, "win32", loc.managed_root, loc.admin_uid)
    [plugin] = _plugins.find("claude-code", windows)
    assert "cannot run on Windows" in plugin.warnings[0][0]


def test_installed_hooks_beside_a_working_plugin_are_two_routes(loc, binary, tmp_path):
    install("claude-code", loc, tmp_path)
    claude_plugin(loc.home)
    checks = report("claude-code", loc, tmp_path)
    [hooks] = checks["claude-code hooks"]
    assert not hooks.ok and "two routes" in hooks.message
    assert hooks.fix is not None and "guardtrellis uninstall claude-code --scope user" in hooks.fix


# --- Cursor ---------------------------------------------------------------------------------


@pytest.mark.parametrize("relative", ["local/guardtrellis-cursor", "local/anything", "cache/m/p/1"])
def test_a_working_cursor_plugin_is_found_by_its_manifest(loc, binary, tmp_path, relative):
    folder = cursor_plugin(loc.home, relative)
    assert [(p.path, p.protects) for p in _plugins.find("cursor", loc)] == [(folder, True)]
    with pytest.raises(Refused, match="plugin for cursor"):
        install("cursor", loc, tmp_path)


def test_the_advisory_preview_is_no_route(loc, binary, tmp_path):
    """Review 1, B2 (b): the published guardtrellis-cursor preview (one advisory hook,
    failClosed false) is not a route: doctor says so, install proceeds with a note."""
    cursor_plugin(loc.home, manifest=PREVIEW_MANIFEST, hooks=PREVIEW_HOOKS)
    [plugin] = _plugins.find("cursor", loc)
    assert not plugin.protects and "advisory preview" in plugin.summary()
    checks = report("cursor", loc, tmp_path)
    assert any("advisory preview" in c.message for c in checks["cursor plugin"])
    assert failing(checks)
    said = install("cursor", loc, tmp_path)
    assert any("is not a working route" in line and "advisory preview" in line for line in said)


def test_doctor_says_truthfully_what_the_preview_does(loc, tmp_path):
    """Review 2, N1: the preview's hook runs its own script with failClosed false, so it
    warns and blocks nothing; with the binary missing doctor does not claim every action
    is blocked, nor that the preview fails closed."""
    cursor_plugin(loc.home, manifest=PREVIEW_MANIFEST, hooks=PREVIEW_HOOKS)
    [plugin] = _plugins.find("cursor", loc)
    assert plugin.warnings == []
    assert "blocks nothing" in plugin.summary() and "failing closed" not in plugin.summary()
    text = " ".join(c.message for c in failing(report("cursor", loc, tmp_path)))
    assert "every action is blocked" not in text and "failing closed" not in text


def test_a_missing_binary_is_named_only_for_guardtrellis_hooks(loc, tmp_path):
    hooks = copy.deepcopy(_plugins.plugin_hooks("cursor"))
    first = next(iter(hooks["hooks"].values()))
    first[0]["failClosed"] = False
    cursor_plugin(loc.home, hooks=hooks)
    [plugin] = _plugins.find("cursor", loc)
    assert not plugin.protects and plugin.warnings == []
    cursor_plugin(loc.home, "local/second")  # GuardTrellis's own: the missing binary is named
    second = next(p for p in _plugins.find("cursor", loc) if p.path.name == "second")
    assert "which is missing" in second.warnings[0][0]


def test_folders_named_guardtrellis_never_count(loc, binary, tmp_path):
    plugins = loc.home / ".cursor" / "plugins"
    (plugins / "local" / "guardtrellis-cursor").mkdir(parents=True)
    (plugins / "guardtrellis-anything").mkdir()
    outside = cursor_plugin(tmp_path / "elsewhere")  # a real plugin, reached only by a link
    (plugins / "local" / "linked").symlink_to(outside)
    assert _plugins.find("cursor", loc) == []
    install("cursor", loc, tmp_path)
    assert report("cursor", loc, tmp_path)["cursor hooks"][0].ok


def test_codex_has_no_plugin_route(loc, binary, tmp_path):
    """Review 1, B2 (c): a leftover ~/.codex/plugins/cache/guardtrellis-* is nothing."""
    stale = loc.home / ".codex" / "plugins" / "cache" / "guardtrellis-old" / "hooks"
    stale.mkdir(parents=True)
    (stale / "hooks.json").write_text("{}")
    assert _plugins.find("codex", loc) == []
    install("codex", loc, tmp_path)
    checks = report("codex", loc, tmp_path)
    assert checks["codex hooks"][0].message.startswith("installed: user (")
    assert "codex plugin" not in checks


def test_plugin_hooks_are_installs_entries_through_the_stable_path():
    for host in ("claude-code", "cursor"):
        shipped: Any = _plugins.plugin_hooks(host)
        expected = hc.entries(host, ["/b/guardtrellis"], "linux")
        assert list(shipped["hooks"]) == list(expected)
        for event, [entry] in shipped["hooks"].items():
            handlers = entry.get("hooks", [entry])
            command = handlers[0]["command"]
            assert command.startswith(hc.PORTABLE_BASH_PREFIX)
            rest = command[len(hc.PORTABLE_BASH_PREFIX) :]
            plain = expected[event].get("hooks", [expected[event]])[0]["command"]
            assert "/b/guardtrellis " + rest == plain
    with pytest.raises(ValueError):
        _plugins.plugin_hooks("codex")
