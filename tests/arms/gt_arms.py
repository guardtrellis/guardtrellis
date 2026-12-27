"""Every hook entry the arms ship, generated from the SDK (WS2.1-2.4).

Arms hold no Python (scripts/check_duplication.py), so the generator lives beside their
tests. Each template under arms/ is the SDK's own output, formatted with
``json.dumps(indent=2)`` (or TOML for Codex's requirements.toml):

- hook entries come from ``guardtrellis install``'s planner (``install.plan_install``) for a
  fresh file, so every command, matcher, timeout, ``onFailure`` and ``failClosed`` is what
  install would write; nothing is typed by hand;
- managed templates name ``SYSTEM_BINARY``, the macOS package's path (and install.sh's with
  ``--prefix /usr/local/guardtrellis``), never a user's home;
- plugin hooks (``cli/_plugins.plugin_hooks``, which doctor checks a plugin against) and the
  shared Copilot file name delivery's stable path as each shell expands it, refusing to run
  where it would not be absolute (``install copilot --scope project --portable``, WS2.5), so
  they name no user or machine path either.

The planner only reads (a config path that does not exist, a receipt directory that does not
exist), so generating writes nothing. ``python tests/arms/gt_arms.py --check`` lists stale
templates; ``--write`` rewrites them (regular files inside arms/ only, never through a link).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import _guard, _plugins
from guardtrellis.cli import install as ins

ROOT = Path(__file__).resolve().parents[2]
ARMS = ROOT / "arms"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

# Delivery's stable path as each shell expands it, refusing to run where it would not be
# absolute: the SDK's guarded portable form (`install copilot --scope project --portable`,
# from WS2.5); cli/_plugins.py builds the plugins' hooks with it.
PORTABLE_BASH_PREFIX = hc.PORTABLE_BASH_PREFIX
PORTABLE_POWERSHELL_BINARY = hc.PORTABLE_POWERSHELL_BINARY
PORTABLE_POWERSHELL_GUARD = hc.PORTABLE_POWERSHELL_GUARD

# Where managed templates expect the binary: the macOS package's stable path
# (packaging/targets.toml), and install.sh's with --prefix /usr/local/guardtrellis on Linux.
SYSTEM_BINARY = "/usr/local/guardtrellis/bin/guardtrellis"

# Stands for the binary while generating; replaced before anything is compared or written.
# Every character is shell-safe, so shlex leaves it unquoted.
SENTINEL = "/@guardtrellis-binary@"
_NOWHERE = Path("/nonexistent-guardtrellis-arms")


def arm_files() -> Iterator[Path]:
    """Collect the same test cases before and after installing VS Code's dev dependencies."""
    for directory, subdirs, files in os.walk(ARMS):
        root = Path(directory)
        if root == ARMS / "vscode" and "node_modules" in subdirs:
            subdirs.remove("node_modules")
        for name in files:
            path = root / name
            if path.is_file():
                yield path


def fresh_install(host: str, binary: str = SENTINEL, policy: str | None = None) -> Any:
    """What ``guardtrellis install HOST`` writes to a config file that does not exist yet,
    parsed: the planner's own output, for a path that is never created."""
    target = hc.Target(host, "managed", _NOWHERE / host / "hooks.json", _NOWHERE)
    loc = hc.Locations(_NOWHERE, _NOWHERE, "linux")
    change = ins.plan_install(target, [binary], loc, _NOWHERE / "state", policy)
    assert change.after is not None and change.before is None
    return json.loads(change.after.decode("utf-8"))


def portable_command(command: str) -> str:
    """A command install wrote for ``SENTINEL`` with the binary replaced by delivery's stable
    path as the shell expands it (the form of WS2.5's portable Copilot ``bash`` entries).
    A Copilot command keeps its guard, and its refusals go to the guard."""
    prefix = SENTINEL + " "
    plain = _guard.unguarded(command)
    if not plain.startswith(prefix):
        raise ValueError("not a command generated for the sentinel binary")
    if plain == command:
        return PORTABLE_BASH_PREFIX + plain[len(prefix) :]
    guard = command.removesuffix("g " + plain)
    return guard + hc.PORTABLE_BASH_GUARDED + plain[len(prefix) :]


def copilot_portable(policy: str | None = None) -> str:
    """What ``guardtrellis install copilot --scope project --portable`` writes to a project
    that has no ``.github/hooks/guardtrellis.json`` yet: the planner's own bytes."""
    project = _NOWHERE / "project"
    path = project / ".github" / "hooks" / "guardtrellis.json"
    target = hc.Target("copilot", "project", path, project, "own")
    loc = hc.Locations(_NOWHERE, project, "linux")
    change = ins.plan_install(target, [SENTINEL], loc, _NOWHERE / "state", policy, True)
    assert change.after is not None and change.before is None
    return change.after.decode("utf-8")


def pretty(value: Any) -> str:
    return json.dumps(value, indent=2) + "\n"


def _toml_string(text: str) -> str:
    # JSON's escapes (\" \\ \n \uXXXX) are TOML basic-string escapes too.
    return json.dumps(text, ensure_ascii=True)


CODEX_REQUIREMENTS_HEADER = """\
# GuardTrellis managed hooks for Codex (arms/codex/README.md, "Organisation rollout").
# Generated from the SDK: tests/arms/gt_arms.py. Every command is what
# `guardtrellis install codex --scope managed` writes for the binary at
# /usr/local/guardtrellis/bin/guardtrellis (the macOS package; on Linux,
# `sh install.sh --prefix /usr/local/guardtrellis`). Codex trusts managed hooks by policy.
#
# Deliver it as /etc/codex/requirements.toml (macOS, Linux),
# %ProgramData%\\OpenAI\\Codex\\requirements.toml (Windows, with the binary's Windows path),
# or through MDM as com.openai.codex:requirements_toml_base64. Merge it into a
# requirements.toml you already have; do not also run `guardtrellis install codex` on
# machines that get it.
#
# To run only managed hooks (no user, project or plugin hooks), add at the top:
# allow_managed_hooks_only = true

# Hooks run even where a user turned them off.
[features]
hooks = true
"""


def codex_requirements(binary: str = SYSTEM_BINARY) -> str:
    """Codex's requirements.toml: ``[features] hooks = true`` and, under ``[hooks]``, the
    entries ``guardtrellis install codex`` writes."""
    hooks = fresh_install("codex", binary)["hooks"]
    lines = [CODEX_REQUIREMENTS_HEADER]
    for event, groups in hooks.items():
        for group in groups:
            lines.append(f"[[hooks.{event}]]")
            for key, item in group.items():
                if key != "hooks":
                    lines.append(f"{key} = {_toml_string(item)}")
            lines.append("")
            for handler in group["hooks"]:
                lines.append(f"[[hooks.{event}.hooks]]")
                for key, item in handler.items():
                    shown = _toml_string(item) if isinstance(item, str) else json.dumps(item)
                    lines.append(f"{key} = {shown}")
                lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def templates() -> dict[str, str]:
    """Relative path under the repo -> the text the arm must hold."""
    return {
        "arms/claude-code/plugin/hooks/hooks.json": pretty(_plugins.plugin_hooks("claude-code")),
        "arms/claude-code/managed/managed-settings.json": pretty(
            fresh_install("claude-code", SYSTEM_BINARY)
        ),
        "arms/codex/managed/requirements.toml": codex_requirements(),
        "arms/copilot/templates/.github/hooks/guardtrellis.json": copilot_portable(),
        "arms/cursor/plugin/hooks/hooks.json": pretty(_plugins.plugin_hooks("cursor")),
        "arms/cursor/managed/hooks.json": pretty(fresh_install("cursor", SYSTEM_BINARY)),
        "arms/cursor/templates/cursorignore": ins._ignore_block(),
    }


def _write(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` inside arms/: a regular file or nothing, never a link, by
    renaming a temporary file into place."""
    arms = os.path.realpath(ARMS)
    parent = os.path.realpath(path.parent)
    if not (parent == arms or parent.startswith(arms + os.sep)):
        raise SystemExit(f"{path} is not inside {ARMS}")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise SystemExit(f"{path} is not a regular file; refusing to replace it")
    descriptor, temporary = tempfile.mkstemp(dir=parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def stale(root: Path = ROOT) -> list[str]:
    """Templates under ``root`` that differ from what the SDK generates (or are missing)."""
    found = []
    for relative, text in templates().items():
        try:
            current = (root / relative).read_bytes()
        except FileNotFoundError:
            current = None
        if current != text.encode("utf-8"):
            found.append(relative)
    return found


def main(argv: list[str]) -> int:
    if argv not in (["--write"], ["--check"]):
        sys.stderr.write("usage: python tests/arms/gt_arms.py --check | --write\n")
        return 2
    found = stale()
    expected = templates()
    for relative in found:
        if argv == ["--write"]:
            path = ROOT / relative
            if not path.parent.is_dir() or path.parent.is_symlink():
                raise SystemExit(f"{path.parent} is missing or a link; create it first")
            _write(path, expected[relative])
            print(f"wrote {relative}")
        else:
            print(f"stale {relative}")
    return 1 if found and argv == ["--check"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
