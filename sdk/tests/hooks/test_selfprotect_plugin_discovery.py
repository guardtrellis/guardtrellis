"""Where self-protection looks for GuardTrellis's own agent plugins, read from hand-made
host state: Claude Code's installed copies and a local-directory marketplace's plugin and
manifest folders; Cursor's plugin folders up to three levels deep, links not followed."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from guardtrellis.hooks import _selfprotect


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def home(tmp_path: Path) -> Path:
    path = tmp_path / "home"
    path.mkdir()
    return path


def plugins(home: Path) -> Path:
    return home / ".claude" / "plugins"


def test_installed_copies_with_absolute_paths_are_found(home, tmp_path):
    copy = str(tmp_path / "cache" / "guardtrellis" / "1.0.0")
    write_json(
        plugins(home) / "installed_plugins.json",
        {
            "plugins": {
                "guardtrellis@guardtrellis": [
                    {"installPath": copy},
                    {"installPath": "relative/path"},
                    {"installPath": 5},
                    "junk",
                ],
                "other@market": [{"installPath": str(tmp_path / "other")}],
            }
        },
    )
    assert _selfprotect._claude_plugin_dirs(str(home)) == [copy]


@pytest.mark.parametrize(
    "installed",
    [[], {"plugins": []}, {"plugins": {"guardtrellis@guardtrellis": {"installPath": "/x/y"}}}],
)
def test_installed_records_of_the_wrong_shape_name_nothing(home, installed):
    write_json(plugins(home) / "installed_plugins.json", installed)
    assert _selfprotect._claude_plugin_dirs(str(home)) == []


def marketplace(
    home: Path, root: Path, items: Any, *, location: bool = False, kind: str = "directory"
) -> None:
    entry: dict[str, Any] = {"source": {"source": kind, "path": str(root)}}
    if location:
        entry["installLocation"] = str(root)
        entry["source"]["path"] = "/elsewhere/not/used"
    write_json(plugins(home) / "known_marketplaces.json", {"guardtrellis": entry})
    write_json(root / ".claude-plugin" / "marketplace.json", {"plugins": items})


ITEMS = [
    {"name": "guardtrellis", "source": "./plugins/gt"},
    {"name": "other", "source": "./plugins/other"},
    {"name": "guardtrellis", "source": "../escape"},
    {"name": "guardtrellis", "source": "./a/../b"},
    {"name": "guardtrellis", "source": "plain"},
    {"name": "guardtrellis", "source": 7},
    "junk",
]


@pytest.mark.parametrize("location", [False, True])
def test_a_local_marketplace_names_its_plugin_folder_and_its_manifest(home, tmp_path, location):
    root = tmp_path / "market"
    marketplace(home, root, ITEMS, location=location)
    assert _selfprotect._claude_plugin_dirs(str(home)) == [
        os.path.join(str(root), "plugins", "gt"),
        os.path.join(str(root), ".claude-plugin"),
    ]


def test_a_marketplace_that_is_not_a_local_folder_names_nothing(home, tmp_path):
    marketplace(home, tmp_path / "market", ITEMS, kind="github")
    assert _selfprotect._claude_plugin_dirs(str(home)) == []


@pytest.mark.parametrize("manifest_plugins", [None, {"guardtrellis": "./x"}, "./x"])
def test_a_manifest_without_a_plugin_list_names_nothing(home, tmp_path, manifest_plugins):
    marketplace(home, tmp_path / "market", manifest_plugins)
    assert _selfprotect._claude_plugin_dirs(str(home)) == []


def test_a_manifest_that_is_not_an_object_names_nothing(home, tmp_path):
    root = tmp_path / "market"
    marketplace(home, root, ITEMS)
    write_json(root / ".claude-plugin" / "marketplace.json", [{"plugins": ITEMS}])
    assert _selfprotect._claude_plugin_dirs(str(home)) == []


def test_a_relative_marketplace_root_names_nothing(home):
    write_json(
        plugins(home) / "known_marketplaces.json",
        {"guardtrellis": {"source": {"source": "directory", "path": "relative/market"}}},
    )
    assert _selfprotect._claude_plugin_dirs(str(home)) == []


# --- Cursor --------------------------------------------------------------------------------------


def cursor_plugin(folder: Path, name: str = "guardtrellis-cursor") -> Path:
    write_json(folder / ".cursor-plugin" / "plugin.json", {"name": name})
    return folder


def test_cursor_plugins_are_found_up_to_three_levels_deep(home):
    root = home / ".cursor" / "plugins"
    one = cursor_plugin(root / "a")
    two = cursor_plugin(root / "b" / "c")
    three = cursor_plugin(root / "d" / "e" / "f")
    cursor_plugin(root / "g" / "h" / "i" / "j")  # four levels: not looked at
    cursor_plugin(root / "k", name="someone-else")
    assert sorted(_selfprotect._cursor_plugin_dirs(str(home))) == sorted(
        map(str, (one, two, three))
    )


def test_cursor_plugin_links_are_not_followed(home, tmp_path):
    outside = cursor_plugin(tmp_path / "outside" / "real")
    root = home / ".cursor" / "plugins"
    root.mkdir(parents=True)
    (root / "link").symlink_to(outside.parent, target_is_directory=True)
    assert _selfprotect._cursor_plugin_dirs(str(home)) == []


def test_no_plugin_folders_name_nothing(home):
    assert _selfprotect._cursor_plugin_dirs(str(home)) == []
    assert _selfprotect._claude_plugin_dirs(str(home)) == []
