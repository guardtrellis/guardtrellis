"""GuardTrellis's plugins laid out as Claude Code and Cursor install them, for the route tests
(cli/_plugins.py). Everything is written under the test's own home."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from guardtrellis.cli import _plugins

CLAUDE_MANIFEST = {"name": "guardtrellis", "version": "0.2.1", "author": {"name": "GuardTrellis"}}
CURSOR_MANIFEST = {
    "name": "guardtrellis-cursor",
    "version": "0.2.1",
    "author": {"name": "Sahil Mathur"},
    "commands": "commands",
    "hooks": "hooks/hooks.json",
}
# The published guardtrellis-cursor preview (bed25db): one advisory prompt hook.
PREVIEW_MANIFEST = {**CURSOR_MANIFEST, "version": "0.1.0-preview.4"}
PREVIEW_HOOKS = {
    "version": 1,
    "hooks": {
        "beforeSubmitPrompt": [
            {"command": "/bin/sh ./scripts/guardtrellis.sh hook", "timeout": 2, "failClosed": False}
        ]
    },
}


def _write(path: Path, value: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))
    return path


def claude_plugin(
    home: Path,
    *,
    manifest: Any = None,
    hooks: Any = None,
    scope: str = "user",
    project: Path | None = None,
    in_place: Path | None = None,
) -> Path:
    """GuardTrellis's plugin installed as `claude plugin install guardtrellis@guardtrellis`
    leaves it (installed_plugins.json, the cached copy, enabledPlugins in the scope's
    settings); with ``in_place``, from a marketplace added from that local folder."""
    base = home / ".claude" / "plugins"
    cache = base / "cache" / "guardtrellis" / "guardtrellis" / "0.2.1"
    folder = in_place / "plugin" if in_place is not None else cache
    for directory in {cache, folder}:
        _write(directory / ".claude-plugin" / "plugin.json", manifest or CLAUDE_MANIFEST)
        _write(
            directory / "hooks" / "hooks.json",
            hooks if hooks is not None else _plugins.plugin_hooks("claude-code"),
        )
    record: dict[str, Any] = {"scope": scope, "installPath": str(cache), "version": "0.2.1"}
    if scope in ("project", "local"):
        assert project is not None
        record["projectPath"] = str(project)
    _write(
        base / "installed_plugins.json",
        {"version": 2, "plugins": {"guardtrellis@guardtrellis": [record]}},
    )
    if in_place is not None:
        _write(
            in_place / ".claude-plugin" / "marketplace.json",
            {"name": "guardtrellis", "plugins": [{"name": "guardtrellis", "source": "./plugin"}]},
        )
        source = {"source": "directory", "path": str(in_place)}
        market = {"source": source, "installLocation": str(in_place)}
    else:
        market = {"source": {"source": "github", "repo": "guardtrellis/guardtrellis"}}
    _write(base / "known_marketplaces.json", {"guardtrellis": market})
    settings_dir = home / ".claude" if scope == "user" else (project or home) / ".claude"
    name = "settings.local.json" if scope == "local" else "settings.json"
    settings(settings_dir / name, enabledPlugins={"guardtrellis@guardtrellis": True})
    return folder


def settings(path: Path, **values: Any) -> Path:
    """Merge ``values`` into a Claude Code settings file."""
    data = json.loads(path.read_text()) if path.exists() else {}
    data.update(values)
    return _write(path, data)


def cursor_plugin(home: Path, relative: str = "local/guardtrellis-cursor", **kw: Any) -> Path:
    folder = home / ".cursor" / "plugins" / relative
    _write(folder / ".cursor-plugin" / "plugin.json", kw.get("manifest") or CURSOR_MANIFEST)
    hooks = kw.get("hooks")
    _write(
        folder / "hooks" / "hooks.json",
        hooks if hooks is not None else _plugins.plugin_hooks("cursor"),
    )
    return folder


def stable_binary(env: dict[str, str]) -> Path:
    """An executable at delivery's stable path for this environment."""
    path = Path(env["XDG_DATA_HOME"]) / "guardtrellis" / "bin" / "guardtrellis"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(stat.S_IRWXU)
    assert os.access(path, os.X_OK)
    return path
