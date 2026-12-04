"""Which paths self-protection guards for GuardTrellis's own binary: the package, the
running binary as invoked, and for a frozen binary its install prefix (``versions/`` or
``current/``), never a prefix as short as the root."""

from __future__ import annotations

import pytest

from guardtrellis.hooks import _selfprotect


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


def test_a_frozen_binary_guards_its_install_prefix():
    found = _selfprotect.binary_paths(None, True, "/opt/gt/versions/1.0/guardtrellis", "/nope/pkg")
    assert "/opt/gt/versions/1.0/guardtrellis" in found and "/opt/gt" in found


def test_a_prefix_as_short_as_one_folder_is_not_guarded():
    found = _selfprotect.binary_paths(None, True, "/gt/versions/1.0/guardtrellis", "/nope/pkg")
    assert "/gt/versions/1.0/guardtrellis" in found and "/gt" not in found and "/" not in found


def test_a_binary_that_is_not_frozen_guards_no_prefix():
    found = _selfprotect.binary_paths(None, False, "/opt/gt/versions/1.0/guardtrellis", "/nope/pkg")
    assert "/opt/gt" not in found and "/opt/gt/versions/1.0/guardtrellis" not in found


@pytest.mark.parametrize(
    ("argv0", "kept"), [("/usr/local/bin/guardtrellis", True), ("/usr/local/bin/other", False)]
)
def test_the_binary_as_invoked_is_guarded_only_under_its_own_name(argv0, kept):
    found = _selfprotect.binary_paths(argv0, False, "/usr/bin/python3", "/nope/pkg")
    assert (argv0 in found) is kept
    assert "/nope/pkg" in found
