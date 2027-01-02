"""Self-protection reads every argument of any tool, in this process: a patch anywhere is
read as a patch, a bare host-config file name is resolved against the working directory,
command keys are read as shell, path keys as paths, and read-only tools are never denied."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from guardtrellis.hooks import _selfprotect

CODE = "self_protection_host_config"


@pytest.fixture
def home(isolate) -> Path:
    path = Path(os.environ["HOME"])
    for name in (".cursor", ".codex", ".claude", "proj"):
        (path / name).mkdir(parents=True, exist_ok=True)
    return path


@pytest.mark.parametrize("value", ["hooks", "HOOKS", "hooks.json"])
def test_a_bare_config_name_is_resolved_against_the_working_directory(home, value):
    assert (
        _selfprotect.inspect("mcp__fs__write", {"target": value}, cwd=str(home / ".cursor")) == CODE
    )


@pytest.mark.parametrize("value", ["hello", "hooks", "notes"])
def test_a_bare_word_outside_a_protected_directory_is_allowed(home, value):
    assert _selfprotect.inspect("mcp__fs__write", {"target": value}, cwd=str(home / "proj")) is None


def test_a_word_with_spaces_is_not_read_as_a_path(home):
    assert (
        _selfprotect.inspect("mcp__fs__write", {"note": "edit hooks"}, cwd=str(home / ".cursor"))
        is None
    )


@pytest.mark.parametrize("lead", ["", "  ", "\n"])
def test_a_patch_in_any_argument_is_read_as_a_patch(home, lead):
    target = home / ".claude" / "settings.json"
    patch = f"{lead}*** Begin Patch\n*** Update File: {target}\n@@\n+{{}}\n*** End Patch"
    assert _selfprotect.inspect("mcp__fs__write", {"body": patch}, cwd=str(home)) == CODE


def test_a_patch_elsewhere_is_allowed(home):
    patch = f"*** Begin Patch\n*** Add File: {home}/proj/a.txt\n+x\n*** End Patch"
    assert _selfprotect.inspect("mcp__fs__write", {"body": patch}, cwd=str(home)) is None


@pytest.mark.parametrize("key", ["command", "cmd", "script", "commands", "CMD"])
def test_a_command_key_is_read_as_a_shell_command(home, key):
    command = f"rm -f {home}/.claude/settings.json"
    assert _selfprotect.inspect("mcp__runner__run", {key: command}, cwd=str(home)) == CODE


@pytest.mark.parametrize(
    "tool", ["Bash", "shell", "mcp__x__run_terminal_cmd", "exec", "local_shell"]
)
def test_a_shell_tools_text_argument_is_a_command(home, tool):
    assert _selfprotect.inspect(tool, f"rm -f {home}/.claude/settings.json", cwd=str(home)) == CODE


def test_text_arguments_of_other_tools_are_paths_only_without_spaces(home):
    target = f"{home}/.claude/settings.json"
    assert _selfprotect.inspect("mcp__fs__write", target, cwd=str(home)) == CODE
    assert _selfprotect.inspect("mcp__fs__write", f"rm -f {target}", cwd=str(home)) is None


@pytest.mark.parametrize("tool", ["Read", "Grep", "mcp__fs__read", "server:glob"])
def test_read_only_tools_are_never_denied(home, tool):
    assert (
        _selfprotect.inspect(tool, {"file_path": f"{home}/.claude/settings.json"}, cwd=str(home))
        is None
    )


def test_an_oversized_argument_is_denied_unread(home):
    assert _selfprotect.inspect("mcp__fs__write", {"note": "x" * 1_000_001}, cwd=str(home)) == CODE
    assert _selfprotect.inspect("mcp__fs__write", {"note": "x" * 1_000_000}, cwd=str(home)) is None


# --- Copiers that hard-link a protected source ----------------------------------------------


@pytest.mark.parametrize(
    ("options", "denied"),
    [
        ("", False),  # a copy only reads its source
        ("-l", True),
        ("-al", True),
        ("--link", True),
        ("--li", True),
        ("--l", True),  # getopt takes any unique abbreviation: cp --l a b makes a hard link
        ("--le", False),  # not an abbreviation of --link
        ("-s", False),
        ("-ls", True),  # -s does not undo cp's -l (only ln's hard default)
        ("-sl", True),
    ],
)
def test_a_copy_that_hard_links_a_protected_source_is_denied(home, options, denied):
    source = home / ".claude" / "settings.json"
    source.write_text("{}")
    command = f"cp {options} {source} copy.json".replace("  ", " ")
    code = _selfprotect.inspect("Bash", {"command": command}, cwd=str(home / "proj"))
    assert code == (CODE if denied else None)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("rsync {s} x", False),
        ("rsync --remove-source-files {s} x", True),  # removes its sources
        ("rsync --remove-sent-files {s} x", True),
        ("rsync --link-dest={d} {s} x", True),  # hard-links from there
        ("rsync --link-dest {d} a x", True),
        ("rsync --log-file={s} a x", True),  # writes its log there
        ("rsync -e 'rm {s}' a x", True),  # its remote shell is a command
        ("rsync --rsh='rm {s}' a x", True),
        ("rsync --exclude={s} a x", False),  # a pattern, not a path it writes
        ("install {s} x", False),
        ("install --mode=644 {s} x", False),
        ("install -m 644 {s} x", False),
        ("install --owner root {s} x", False),
        ("install -d {s} x", True),  # creates every operand
        ("install --directory {s} x", True),
        ("install --dir {s} x", True),
        ("ln {s} x", True),  # a hard link by default
        ("ln {s}", True),
        ("ln -s {s} x", False),
        ("ln --symbolic {s} x", False),
        ("ln --sym {s} x", False),
        ("cp -t x {s}", False),
        ("cp --target-directory x {s}", False),
        ("cp --target-directory={d} a", False),  # ~/.claude/a is not protected
        ("cp a {d}", False),
        ("cp ./settings.json {d}", True),  # a directory counts as the file copied into it
        ("cp -t {d} ./settings.json", True),
        ("cp --suffix=.bak a x", False),
        ("cp --unknown={s} a x", True),  # an unknown option's value: as for any program
        ("cp a --link {s} x", True),  # an option after an operand: every word counts
        ("mv {s} x", True),
        ("cp {s}", True),  # a lone operand is taken as the destination
        ("ln /", False),  # a link named after "/" has no name: nothing to check
        ("cp ./settings.json ../other/.claude/", True),  # a trailing slash names a directory
        ("cp ./settings.json ../other/.claude", False),  # a file named .claude
        ("mv ./settings.json ../other/.claude/", True),
        ("mv ./settings.json ../other/.claude", False),
        ("install {s}", True),
    ],
)
def test_copiers_write_only_what_they_write(home, command, denied):
    source = home / ".claude" / "settings.json"
    source.write_text("{}")
    text = command.format(s=source, d=home / ".claude")
    code = _selfprotect.inspect("Bash", {"command": text}, cwd=str(home / "proj"))
    assert code == (CODE if denied else None)
