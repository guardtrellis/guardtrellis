"""Self-protection covers the plugin route (WS2 review 1, S2): an agent cannot disable,
uninstall or edit GuardTrellis's own Claude Code or Cursor plugin, or remove its folder.
Precision first: other plugins, reads, installs and enables are left alone."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pluginutil import claude_plugin, cursor_plugin

from guardtrellis.hooks import _selfprotect

ID = "guardtrellis@guardtrellis"

DENIED = [
    f"claude plugin disable {ID}",
    "claude plugin disable guardtrellis",
    f"claude plugins uninstall {ID}",
    f"claude plugin remove {ID} --scope project",
    f"claude plugin uninstall --scope user {ID}",
    "claude plugin disable --all",
    "claude plugin disable -a",
    "claude plugin marketplace remove guardtrellis",
    "claude plugin marketplace rm guardtrellis",
    f"/opt/node22/bin/claude plugin uninstall {ID}",
    f"cd /tmp && claude plugin disable {ID}",
    f"echo ok; claude plugin disable '{ID}'",
    f"sudo claude plugin disable {ID}",
    f"env FOO=1 claude plugin disable {ID}",
    f"npx @anthropic-ai/claude-code plugin disable {ID}",
    # Review 2, S2: the same command parsing as the rest of self-protection.
    f"time -p claude plugin disable {ID}",
    f"nice -n 5 claude plugin disable {ID}",
    f"sudo -E claude plugin disable {ID}",
    f"sudo -u root claude plugin uninstall {ID}",
    f"env -u FOO claude plugin disable {ID}",
    f"timeout -s KILL 5 claude plugin disable {ID}",
    f"nohup claude plugin disable {ID} &",
    f"bash -c 'claude plugin disable {ID}'",
    f'sh -c "claude plugin uninstall {ID}"',
    f"bash -lc 'nice -n 5 claude plugin disable {ID}'",
    f'eval "claude plugin remove {ID}"',
    f"echo {ID} | xargs claude plugin disable",
    f"printf '%s\\n' {ID} | xargs -n 1 claude plugin uninstall",
    "echo guardtrellis | xargs claude plugin marketplace remove",
    f"npx -y @anthropic-ai/claude-code plugin disable {ID}",
    "sh -c 'claude plugin marketplace remove guardtrellis'",
    "rm -rf ~/.claude/plugins/cache/guardtrellis",
    "rm -rf ~/.claude/plugins/marketplaces/guardtrellis",
    "echo '{}' > ~/.claude/plugins/cache/guardtrellis/guardtrellis/0.2.1/hooks/hooks.json",
    "rm -rf ~/.cursor/plugins/local/guardtrellis-cursor",
    "mv ~/.cursor/plugins/local/guardtrellis-cursor /tmp/x",
    "sed -i d ~/.cursor/plugins/local/guardtrellis-cursor/hooks/hooks.json",
]

ALLOWED = [
    "claude plugin disable other-plugin@market",
    # Only GuardTrellis's own plugin and marketplace: an old or foreign guardtrellis@ plugin
    # can still be removed (review 2, S2 precision note).
    "claude plugin uninstall guardtrellis@acme-legacy",
    "claude plugin disable guardtrellis@other-market",
    "echo guardtrellis@acme | xargs claude plugin uninstall",
    f"echo {ID} | xargs echo",
    f"bash -c 'echo claude plugin disable {ID}'",
    "sh -c 'claude plugin list'",
    f"time -p claude plugin enable {ID}",
    "claude plugin uninstall formatter@acme",
    f"claude plugin install {ID}",
    f"claude plugin enable {ID}",
    f"claude plugin update {ID}",
    "claude plugin list",
    "claude plugin marketplace remove acme",
    f"git commit -m 'claude plugin disable {ID}'",
    f"echo claude plugin disable {ID}",
    "cat ~/.claude/plugins/cache/guardtrellis/guardtrellis/0.2.1/hooks/hooks.json",
    "rm -rf ~/.claude/plugins/cache/acme",
    "rm -rf ~/.cursor/plugins/local/other-plugin",
    "ls ~/.cursor/plugins/local",
]


def inspect(tool: str, arguments: Any, cwd: Path) -> str | None:
    _selfprotect._PLUGIN_DIRS = None  # each hook run is a process of its own
    return _selfprotect.inspect(tool, arguments, cwd=str(cwd))


@pytest.mark.parametrize("command", DENIED)
def test_disabling_or_removing_guardtrellis_s_plugin_is_denied(tmp_path, isolate, command):
    # A command naming guardtrellis with rm or remove is also caught by the binary's rule.
    assert inspect("Bash", {"command": command}, tmp_path) in (
        "self_protection_host_config",
        "self_protection_binary",
    )


@pytest.mark.parametrize("command", ALLOWED)
def test_other_plugins_and_harmless_commands_are_allowed(tmp_path, isolate, command):
    assert inspect("Bash", {"command": command}, tmp_path) is None


def test_file_tools_writing_the_plugin_are_denied(tmp_path, isolate):
    home = Path(isolate["HOME"])
    claude = claude_plugin(home)
    cursor = cursor_plugin(home, "local/renamed-folder")  # found by its manifest, not its name
    for folder in (claude, cursor):
        target = str(folder / "hooks" / "hooks.json")
        assert inspect("Write", {"file_path": target, "content": "{}"}, tmp_path)
        assert inspect(
            "Edit", {"file_path": target, "old_string": "a", "new_string": "b"}, tmp_path
        )
        assert inspect("Bash", {"command": f"rm -rf {folder}"}, tmp_path)
        assert inspect("Read", {"file_path": target}, tmp_path) is None


def test_on_windows_plugins_are_found_in_the_profile_folder_too(tmp_path, isolate, monkeypatch):
    """Claude Code and Cursor on Windows keep their plugins under %USERPROFILE%, which
    $HOME (``~`` in Git Bash, read first there) need not name."""
    import ntpath
    import os

    from guardtrellis.hooks import _paths

    profile = tmp_path / "profile"
    monkeypatch.setattr(os.path, "expanduser", ntpath.expanduser)
    monkeypatch.setattr(_paths, "_WINDOWS", True)
    monkeypatch.setenv("USERPROFILE", str(profile))
    claude = claude_plugin(profile)
    cursor = cursor_plugin(profile, "local/renamed-folder")
    for folder in (claude, cursor):
        assert inspect("Write", {"file_path": str(folder / "x.txt"), "content": ""}, tmp_path)
    for folder in (claude_plugin(Path(isolate["HOME"])), cursor_plugin(Path(isolate["HOME"]))):
        assert inspect("Write", {"file_path": str(folder / "x.txt"), "content": ""}, tmp_path)


def test_a_plugin_run_in_place_from_a_folder_is_protected(tmp_path, isolate):
    """A marketplace added from a local folder runs the plugin there (a clone of the
    repository): that plugin folder is protected, the rest of the clone is not."""
    clone = tmp_path / "clone" / "arms" / "claude-code"
    folder = claude_plugin(Path(isolate["HOME"]), in_place=clone)
    assert inspect("Write", {"file_path": str(folder / "hooks" / "hooks.json")}, tmp_path)
    assert inspect("Write", {"file_path": str(clone / "README.md")}, tmp_path) is None
    assert inspect("Write", {"file_path": str(tmp_path / "clone" / "x.txt")}, tmp_path) is None


def test_removing_a_folder_that_holds_the_plugin_is_denied(tmp_path, isolate):
    """Review 2, S2: `rm -rf ~/.cursor/plugins` takes the plugin away as surely as removing
    its own folder; so do `rm -rf ~/.claude/plugins` and moving either."""
    home = Path(isolate["HOME"])
    claude_plugin(home)
    cursor_plugin(home)
    (home / ".cursor" / "plugins" / "local" / "other-plugin").mkdir()
    for command in [
        "rm -rf ~/.cursor/plugins",
        "rm -rf ~/.cursor/plugins/local",
        "mv ~/.cursor/plugins /tmp/elsewhere",
        "nice -n 5 rm -rf ~/.cursor/plugins",
        "sh -c 'rm -rf ~/.cursor/plugins'",
        "rm -rf ~/.claude/plugins",
        "rm -rf ~/.claude/plugins/cache",
        "cd ~/.cursor && rm -rf plugins",
    ]:
        assert inspect("Bash", {"command": command}, tmp_path), command
    for command in [
        "rm -rf ~/.cursor/plugins/local/other-plugin",
        "rm -rf ~/.claude/plugins/cache/acme",
        "ls -la ~/.cursor/plugins",
    ]:
        assert inspect("Bash", {"command": command}, tmp_path) is None, command


def test_without_guardtrellis_s_plugin_the_plugins_folder_is_not_protected(tmp_path, isolate):
    home = Path(isolate["HOME"])
    (home / ".cursor" / "plugins" / "local" / "other-plugin").mkdir(parents=True)
    assert inspect("Bash", {"command": "rm -rf ~/.cursor/plugins"}, tmp_path) is None


def test_the_directory_marketplace_s_manifest_is_protected(tmp_path, isolate):
    """Review 2, S2: Claude Code finds an in-place plugin through its marketplace's
    manifest; breaking that file stops every hook."""
    clone = tmp_path / "clone" / "arms" / "claude-code"
    claude_plugin(Path(isolate["HOME"]), in_place=clone)
    manifest = clone / ".claude-plugin" / "marketplace.json"
    assert inspect("Bash", {"command": f"echo x > {manifest}"}, tmp_path)
    assert inspect("Write", {"file_path": str(manifest), "content": "{}"}, tmp_path)
    assert inspect("Bash", {"command": f"rm -rf {clone / '.claude-plugin'}"}, tmp_path)
    assert inspect("Bash", {"command": f"rm -rf {clone}"}, tmp_path)
    assert inspect("Read", {"file_path": str(manifest)}, tmp_path) is None
    assert inspect("Write", {"file_path": str(clone / "README.md")}, tmp_path) is None
