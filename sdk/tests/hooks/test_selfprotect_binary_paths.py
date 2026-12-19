"""Which paths self-protection guards for GuardTrellis's own binary: the package, the
running binary as invoked, and for a frozen binary its install prefix (``versions/`` or
``current/``), never a prefix as short as the root."""

from __future__ import annotations

import os

import pytest

from guardtrellis.hooks import _paths, _selfprotect


@pytest.mark.parametrize(
    ("path", "prefix"),
    [
        ("/opt/gt/versions/1.0/guardtrellis", "/opt/gt"),
        ("/opt/gt/current/guardtrellis", "/opt/gt"),
        ("/opt/gt/CURRENT/guardtrellis", "/opt/gt"),
        ("C:\\gt\\versions\\1\\gt.exe", "C:/gt"),
        ("/versions/x", "/"),
        ("/opt/versions", None),  # the folder must hold something
        ("/a/b/c", None),
    ],
)
def test_the_install_prefix_is_above_versions_or_current(path, prefix):
    assert _selfprotect._install_prefix(path) == prefix


def folded(path: str) -> str:
    """``path`` as binary_paths gives it: absolute (on Windows, on the current drive), folded."""
    return _paths.fold(os.path.abspath(path))


def test_a_frozen_binary_guards_its_install_prefix():
    found = _selfprotect.binary_paths(None, True, "/opt/gt/versions/1.0/guardtrellis", "/nope/pkg")
    assert folded("/opt/gt/versions/1.0/guardtrellis") in found and folded("/opt/gt") in found


def test_a_prefix_as_short_as_one_folder_is_not_guarded():
    found = _selfprotect.binary_paths(None, True, "/gt/versions/1.0/guardtrellis", "/nope/pkg")
    assert folded("/gt/versions/1.0/guardtrellis") in found
    assert folded("/gt") not in found and folded("/") not in found


def test_a_binary_that_is_not_frozen_guards_no_prefix():
    found = _selfprotect.binary_paths(None, False, "/opt/gt/versions/1.0/guardtrellis", "/nope/pkg")
    assert folded("/opt/gt") not in found
    assert folded("/opt/gt/versions/1.0/guardtrellis") not in found


@pytest.mark.parametrize(
    ("argv0", "kept"), [("/usr/local/bin/guardtrellis", True), ("/usr/local/bin/other", False)]
)
def test_the_binary_as_invoked_is_guarded_only_under_its_own_name(argv0, kept):
    found = _selfprotect.binary_paths(argv0, False, "/usr/bin/python3", "/nope/pkg")
    assert (folded(argv0) in found) is kept
    assert folded("/nope/pkg") in found


# --- Claude Code's CLI removing GuardTrellis's plugin -------------------------------------------

DENY = "self_protection_host_config"


@pytest.mark.parametrize(
    ("words", "from_stdin", "before", "code"),
    [
        (["claude", "plugin", "disable", "guardtrellis@guardtrellis"], False, [], DENY),
        (["claude", "plugins", "uninstall", "GuardTrellis"], False, [], DENY),
        (["claude", "plugin", "remove", "guardtrellis"], False, [], DENY),
        (["claude", "plugin", "rm", "guardtrellis"], False, [], DENY),
        (["claude", "plugin", "disable", "--all"], False, [], DENY),
        (["claude", "plugin", "disable", "-a"], False, [], DENY),
        (["claude", "plugin", "disable", "other"], False, [], None),
        (["claude", "plugin", "install", "guardtrellis"], False, [], None),
        (["claude", "plugin", "list"], False, [], None),
        (["claude", "plugin", "marketplace", "remove", "guardtrellis"], False, [], DENY),
        (["claude", "plugin", "marketplace", "rm", "guardtrellis"], False, [], DENY),
        (["claude", "plugins", "marketplaces", "remove", "guardtrellis"], False, [], DENY),
        (["claude", "plugin", "marketplace", "remove", "other"], False, [], None),
        (["claude", "plugin", "marketplace", "add", "guardtrellis"], False, [], None),
        (["claude", "plugin", "marketplace"], False, [], None),
        (["/usr/bin/claude-code", "plugin", "uninstall", "guardtrellis"], False, [], DENY),
        (["npx", "claude", "plugin", "uninstall", "guardtrellis"], False, [], DENY),
        (["npx", "-y", "claude", "plugin", "uninstall", "guardtrellis"], False, [], DENY),
        (["npx", "-p", "pkg", "claude", "plugin", "uninstall", "guardtrellis"], False, [], DENY),
        (["bunx", "claude-code", "plugin", "uninstall", "guardtrellis"], False, [], DENY),
        (["npx"], False, [], None),
        (["npx", "-y"], False, [], None),
        (["claude"], False, [], None),
        (["echo", "claude", "plugin", "uninstall", "guardtrellis"], False, [], None),
        (["claude", "plugin", "uninstall"], True, ["echo", "guardtrellis"], DENY),  # via xargs
        (["claude", "plugin", "uninstall"], False, ["echo", "guardtrellis"], None),
        (["claude", "plugin", "marketplace", "remove"], True, ["guardtrellis"], DENY),
        (["claude", "plugin", "marketplace", "remove"], False, ["guardtrellis"], None),
    ],
)
def test_the_claude_cli_may_not_remove_guardtrellis_plugin(words, from_stdin, before, code):
    assert _selfprotect._plugin_argv(words, from_stdin, before) == code
