"""GuardTrellis's plugins for Claude Code and Cursor (arms/claude-code, arms/cursor), and
whether one is a working route for its host: one install route per host
(docs/spec/hook-cli.md). ``install`` refuses beside a working route, and ``doctor`` reports
it, or reports a plugin that does not protect.

A plugin is a working route only when all of these hold:

- **It is GuardTrellis's.** Its manifest names the plugin and the publisher GuardTrellis
  ships (``SPECS``). A file or folder's name never counts.
- **Its hooks are GuardTrellis's.** Its hooks file is exactly ``plugin_hooks(host)``: every
  event install hooks, each running ``guardtrellis hook <host> --protocol 1 --event <Event>``
  through delivery's stable path as the shell expands it (refusing to run where that path
  would not be absolute), and failing closed (Claude Code's ``onFailure: "block"``,
  Cursor's ``failClosed: true``). The published guardtrellis-cursor preview, whose one hook
  is advisory (``failClosed: false``), is not a route.
- **The host runs it.** Claude Code: it is installed for this user or this project
  (``~/.claude/plugins/installed_plugins.json``; a marketplace added from a local folder
  runs the plugin in place); the ``enabledPlugins`` entry that wins is ``true`` (managed
  settings, ``managed-settings.json`` then ``managed-settings.d/*.json`` with the later file
  winning, then the project's ``settings.local.json``, then its ``settings.json``, then the
  user's ``~/.claude/settings.json``); with no entry in any of them Claude Code runs none of
  its hooks (WS2 review 2, S1). No settings file sets ``disableAllHooks``, and no managed
  file sets ``allowManagedHooksOnly`` (which, by Claude Code's settings schema, keeps plugin
  hooks from loading; a lock, so any managed file's ``true`` counts). Claude Code does not
  read ``~/.claude/settings.local.json``. Cursor: it is installed under
  ``~/.cursor/plugins`` (Cursor keeps no enabled state GuardTrellis can read).

A working route can still have warnings: its hooks call the binary at delivery's stable
path, so where that binary is missing (or on Windows, where the hooks cannot run) they fail
closed and every action is blocked. Those warnings are given only for a plugin whose hooks
are GuardTrellis's. Codex and Copilot have no plugin route.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import _hostconfig as hc
from ._hostconfig import Locations


@dataclass(frozen=True)
class Spec:
    """What identifies GuardTrellis's plugin for one host."""

    name: str
    publisher: str
    manifest: str  # the manifest's path inside the plugin
    plugin_id: str | None = None  # Claude Code's <plugin>@<marketplace>


SPECS = {
    "claude-code": Spec(
        "guardtrellis", "GuardTrellis", ".claude-plugin/plugin.json", "guardtrellis@guardtrellis"
    ),
    "cursor": Spec("guardtrellis-cursor", "Sahil Mathur", ".cursor-plugin/plugin.json"),
}
_SENTINEL = "/@guardtrellis-binary@"
# How far below ~/.cursor/plugins a plugin's folder is looked for, and how many entries.
_CURSOR_DEPTH = 4
_CURSOR_ENTRIES = 5000


def plugin_hooks(host: str) -> dict[str, Any]:
    """The hooks file GuardTrellis's plugin for ``host`` ships: install's own entries, each
    calling the binary through delivery's stable path as the shell expands it."""
    prefix = _SENTINEL + " "

    def portable(value: Any) -> Any:
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if key == "command" and isinstance(item, str):
                    if not item.startswith(prefix):
                        raise ValueError("not an entry generated for the sentinel binary")
                    out[key] = hc.PORTABLE_BASH_PREFIX + item[len(prefix) :]
                else:
                    out[key] = portable(item)
            return out
        if isinstance(value, list):
            return [portable(item) for item in value]
        return value

    found = hc.entries(host, [_SENTINEL], "linux")
    hooks = {event: [portable(entry)] for event, entry in found.items()}
    if host == "claude-code":
        return {"hooks": hooks}
    if host == "cursor":
        return {"version": 1, "hooks": hooks}
    raise ValueError(f"{host} has no GuardTrellis plugin")


@dataclass
class Plugin:
    """One GuardTrellis plugin found for a host: where it runs from, why it does not protect
    (``problems``, each ``(why, fix)``), and what is wrong although it protects
    (``warnings``)."""

    host: str
    path: Path
    problems: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[tuple[str, str]] = field(default_factory=list)

    @property
    def protects(self) -> bool:
        return not self.problems

    def summary(self) -> str:
        return "; ".join(why for why, _ in self.problems)


def _json(path: Path, follow: bool = False) -> Any:
    """A JSON file's value, or None: never anything but a regular file, at most 4 MiB, and
    never through a link unless ``follow`` (managed settings, which an administrator may
    link into place)."""
    try:
        info = os.stat(path) if follow else os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4 * 1024 * 1024:
            return None
        with open(path, "rb") as handle:
            return json.loads(handle.read())
    except (OSError, ValueError):
        return None


def _same(a: str, b: Path) -> bool:
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except (OSError, ValueError):
        return False


def _publisher(manifest: Mapping[str, Any]) -> object:
    author = manifest.get("author")
    return author.get("name") if isinstance(author, dict) else author


def _identity(spec: Spec, manifest: Any) -> str | None:
    """Why ``manifest`` is not GuardTrellis's plugin for this host, or None."""
    if not isinstance(manifest, dict):
        return "it has no readable manifest"
    if manifest.get("name") != spec.name or _publisher(manifest) != spec.publisher:
        return (
            f"its manifest names {manifest.get('name')!r} by {_publisher(manifest)!r}, not "
            f"GuardTrellis's {spec.name!r} by {spec.publisher!r}"
        )
    return None


def _hooks_problem(host: str, directory: Path, manifest: Mapping[str, Any]) -> str | None:
    """Why the plugin in ``directory`` does not run exactly GuardTrellis's hooks, or None."""
    declared = manifest.get("hooks")
    allowed = (None,) if host == "claude-code" else (None, "hooks/hooks.json", "./hooks/hooks.json")
    if declared not in allowed:
        return "its manifest declares hooks of its own"
    hooks = _json(directory / "hooks" / "hooks.json")
    if hooks == plugin_hooks(host):
        return None
    if hooks is None:
        return "it has no readable hooks file"
    if isinstance(manifest.get("version"), str) and "preview" in manifest["version"]:
        return (
            f"it is the {manifest.get('name')} advisory preview: its one prompt hook warns "
            "and blocks nothing, and tool calls, file reads and tool output are not checked"
        )
    return (
        "its hooks are not GuardTrellis's (guardtrellis hook --protocol 1 on every event, "
        "through the stable path, failing closed)"
    )


def _binary_warning(
    host: str, loc: Locations, environ: Mapping[str, str]
) -> tuple[str, str] | None:
    if loc.platform.startswith(("win", "cygwin")):
        return (
            "its hooks cannot run on Windows (the stable path they call is a macOS and Linux "
            "one), so every action is blocked",
            f"remove the plugin and run guardtrellis install {host}",
        )
    problem = hc.portable_problem(environ, loc.home, loc.platform)
    if problem is not None:
        return (f"{problem}: every action is blocked", "set it to an absolute path")
    binary = hc.portable_binary(environ, loc.home, loc.platform)
    if not os.access(binary, os.X_OK):
        return (
            f"its hooks call {binary}, which is missing: every action is blocked",
            "install the binary with the install script's default location (install/README.md)",
        )
    return None


# --- Claude Code ------------------------------------------------------------------------------


def _managed_files(loc: Locations) -> list[Path]:
    """Claude Code's managed settings files in the order it merges them:
    ``managed-settings.json``, then the ``*.json`` files of ``managed-settings.d`` beside it
    in alphabetical order (hidden files skipped); a later file's value wins."""
    try:
        targets = hc.targets("claude-code", "managed", loc)
    except hc.Refused:
        return []
    found: list[Path] = []
    for target in targets:
        found.append(target.path)
        folder = target.path.parent / "managed-settings.d"
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        found += [folder / n for n in names if n.endswith(".json") and not n.startswith(".")]
    return found


def _claude_settings(loc: Locations) -> list[tuple[str, Path]]:
    """Claude Code's settings files, highest precedence first (the last managed file
    first). ``~/.claude/settings.local.json`` is not one: Claude Code does not read it."""
    found = [("managed", path) for path in reversed(_managed_files(loc))]
    found += [
        ("local", loc.project / ".claude" / "settings.local.json"),
        ("project", loc.project / ".claude" / "settings.json"),
        ("user", loc.home / ".claude" / "settings.json"),
    ]
    return found


def claude_settings_problems(loc: Locations) -> list[tuple[str, str]]:
    """Why Claude Code would not run GuardTrellis's plugin's hooks, from its settings."""
    spec = SPECS["claude-code"]
    problems: list[tuple[str, str]] = []
    files = [
        (scope, path, _json(path, follow=scope == "managed"))
        for scope, path in _claude_settings(loc)
    ]
    for _, path, data in files:
        plugins = data.get("enabledPlugins") if isinstance(data, dict) else None
        if isinstance(plugins, dict) and spec.plugin_id in plugins:
            if plugins[spec.plugin_id] is not True:
                problems.append(
                    (
                        f"it is disabled in {path} (enabledPlugins)",
                        f"claude plugin enable {spec.plugin_id}, or remove that entry",
                    )
                )
            break
    else:
        # No settings file enables it: Claude Code runs none of its hooks (review 2, S1).
        problems.append(
            (
                "it is not enabled in any settings file (enabledPlugins), so Claude Code runs "
                "none of its hooks",
                f"claude plugin enable {spec.plugin_id}",
            )
        )
    for scope, path, data in files:
        if not isinstance(data, dict):
            continue
        if data.get("disableAllHooks") is True:
            problems.append(
                (f"disableAllHooks is on in {path}: no hook runs", f"remove it from {path}")
            )
        if scope == "managed" and data.get("allowManagedHooksOnly") is True:
            problems.append(
                (
                    f"allowManagedHooksOnly is on in {path}: Claude Code loads no plugin hooks",
                    "use managed hooks: guardtrellis install claude-code --scope managed",
                )
            )
    return problems


def _claude_dirs(loc: Locations) -> list[Path]:
    """Where Claude Code runs the installed guardtrellis@guardtrellis plugin from, for this
    user or this project: in place for a marketplace added from a local folder, else the
    copy it installed."""
    spec = SPECS["claude-code"]
    base = loc.home / ".claude" / "plugins"
    installed = _json(base / "installed_plugins.json")
    plugins = installed.get("plugins") if isinstance(installed, dict) else None
    records = plugins.get(spec.plugin_id) if isinstance(plugins, dict) else None
    if not isinstance(records, list):
        return []
    in_place = _in_place(base, spec)
    found: list[Path] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        project = record.get("projectPath")
        if record.get("scope") in ("project", "local") and not (
            isinstance(project, str) and _same(project, loc.project)
        ):
            continue
        path = in_place or record.get("installPath")
        if isinstance(path, (str, Path)) and str(path) and Path(path) not in found:
            found.append(Path(path))
    return found


def _in_place(base: Path, spec: Spec) -> Path | None:
    """The plugin's folder in a marketplace added from a local folder (Claude Code runs it
    there), or None."""
    assert spec.plugin_id is not None
    market = spec.plugin_id.split("@", 1)[1]
    known = _json(base / "known_marketplaces.json")
    entry = known.get(market) if isinstance(known, dict) else None
    if not isinstance(entry, dict):
        return None
    source = entry.get("source")
    if not isinstance(source, dict) or source.get("source") != "directory":
        return None
    root = entry.get("installLocation") or source.get("path")
    if not isinstance(root, str) or not root:
        return None
    manifest = _json(Path(root) / ".claude-plugin" / "marketplace.json")
    for item in manifest.get("plugins", []) if isinstance(manifest, dict) else []:
        relative = item.get("source") if isinstance(item, dict) else None
        if item.get("name") == spec.name and isinstance(relative, str):
            if relative.startswith("./") and ".." not in relative.split("/"):
                return Path(root) / relative[2:]
    return None


# --- Cursor -----------------------------------------------------------------------------------


def _cursor_dirs(loc: Locations) -> list[Path]:
    """Plugin folders under ~/.cursor/plugins whose manifest names GuardTrellis's plugin
    (folders are not followed through links)."""
    spec = SPECS["cursor"]
    root = loc.home / ".cursor" / "plugins"
    found: list[Path] = []
    seen = 0
    for directory, dirs, _ in os.walk(root, followlinks=False):
        here = Path(directory)
        depth = len(here.relative_to(root).parts)
        seen += len(dirs)
        if depth >= _CURSOR_DEPTH or seen > _CURSOR_ENTRIES:
            dirs[:] = []
        else:
            dirs[:] = [name for name in sorted(dirs) if not (here / name).is_symlink()]
        manifest = _json(here / spec.manifest)
        if isinstance(manifest, dict) and manifest.get("name") == spec.name:
            found.append(here)
    return found


def find(host: str, loc: Locations, environ: Mapping[str, str] | None = None) -> list[Plugin]:
    """Every plugin that is, by its manifest's name, GuardTrellis's for ``host``, with why it
    does or does not protect."""
    environ = os.environ if environ is None else environ
    spec = SPECS.get(host)
    if spec is None:
        return []
    dirs: list[Path]
    settings: list[tuple[str, str]] = []
    if host == "claude-code":
        dirs = _claude_dirs(loc)
        settings = claude_settings_problems(loc) if dirs else []
    else:
        dirs = _cursor_dirs(loc)
    found: list[Plugin] = []
    for directory in dirs:
        plugin = Plugin(host, directory)
        manifest = _json(directory / spec.manifest)
        why = _identity(spec, manifest)
        if why is not None:
            plugin.problems.append((why, "remove it, or install GuardTrellis's plugin"))
        else:
            assert isinstance(manifest, dict)
            hooks = _hooks_problem(host, directory, manifest)
            if hooks is not None:
                plugin.problems.append(
                    (
                        hooks,
                        "remove it, then install GuardTrellis's current plugin or run "
                        f"guardtrellis install {host}",
                    )
                )
        ours = not plugin.problems  # GuardTrellis's manifest and hooks
        plugin.problems += settings
        warning = _binary_warning(host, loc, environ) if ours else None
        if warning is not None:
            plugin.warnings.append(warning)
        found.append(plugin)
    return found


def route(host: str, loc: Locations, environ: Mapping[str, str] | None = None) -> Plugin | None:
    """The plugin that is a working route for ``host``, if one is."""
    return next((p for p in find(host, loc, environ) if p.protects), None)
