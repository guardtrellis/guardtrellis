"""Path excludes (WS1.6): globs relative to the project root that no path trick can stretch
over GuardTrellis's own config, hook files or credential files."""

from __future__ import annotations

import os

import pytest

from guardtrellis.config import PROTECTED, protected_path
from guardtrellis.config._paths import PatternError, check_pattern, compile_pattern
from tests.config_layers import (
    Layers,
    home_in_tmp,  # noqa: F401 (autouse: HOME and XDG_* in tmp)
)


@pytest.fixture
def layers(tmp_path):
    return Layers(tmp_path)


def touch(path, text="x"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.mark.parametrize(
    ("pattern", "path", "matches"),
    [
        ("tests/fixtures/**", "tests/fixtures/a.txt", True),
        ("tests/fixtures/**", "tests/fixtures/deep/er/a.txt", True),
        ("tests/fixtures/**", "tests/fixturesX/a.txt", False),
        ("tests/fixtures", "tests/fixtures/a.txt", True),
        ("tests/fixtures/", "tests/fixtures/a.txt", True),
        ("*.snap", "a.snap", True),
        ("*.snap", "dir/a.snap", False),
        ("**/*.snap", "dir/sub/a.snap", True),
        ("**/*.snap", "a.snap", True),
        ("docs/*.md", "docs/a.md", True),
        ("docs/*.md", "docs/sub/a.md", False),
        ("a?c.txt", "abc.txt", True),
        ("a?c.txt", "a/c.txt", False),
        ("src/**/gen/*.py", "src/gen/x.py", True),
        ("src/**/gen/*.py", "src/a/b/gen/x.py", True),
        ("**", "anything/at/all", True),
        ("Tests/**", "tests/a", False),
        ("src/**/gen/*.py", "src/xgen/x.py", False),
        ("**/build", "mybuild/a", False),
        ("**/build", "a/build/x", True),
        ("a/**", "ab/c", False),
    ],
)
def test_glob_semantics(pattern, path, matches):
    assert bool(compile_pattern(check_pattern(pattern)).fullmatch(path)) is matches


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        " a",
        "/etc/**",
        "C:/x",
        "c:x",
        "../x",
        "a/../b",
        "a/./b",
        "a//b",
        "a\\b",
        "[ab]",
        "{a,b}",
        "a\x00b",
        "x" * 300,
        5,
    ],
)
def test_unusable_patterns_are_rejected(pattern):
    with pytest.raises(PatternError):
        check_pattern(pattern)


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.local",
        "app/.env.production",
        "prod.env",
        ".ENV",
        "app/.Env.Local",
        ".env.",
        ".env ",
        ".env::$DATA",
        # Names Windows treats as the same file.
        "keys/server.pem.",
        "keys/server.pem ",
        "keys/server.pem::$DATA",
        "keys/server.PEM. .",
        ".npmrc.",
        "x/.ssh./id",
        "\uff0eenv",  # fullwidth full stop
        "keys/server.pem",
        "keys/SERVER.PEM",
        "home/.ssh/id_ed25519",
        "x/.aws/credentials",
        "x/.AWS/config",
        ".guardtrellis.toml",
        "sub/.GuardTrellis.toml",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/hooks.json",
        ".codex/config.toml",
        ".github/hooks/guard.json",
        "u/.config/guardtrellis/fingerprint-salt",
        "u/.config/GuardTrellis/config.toml",
        "id_rsa",
        ".npmrc",
        ".netrc",
    ],
)
def test_protected_paths(tmp_path, path):
    assert protected_path(tmp_path / path)
    assert protected_path(path, tmp_path)


@pytest.mark.parametrize(
    "path",
    [
        "src/app.py",
        "tests/fixtures/sample.json",
        "README.md",
        "environment.py",
        "src/guardtrellis/engine.py",
    ],
)
def test_ordinary_paths_are_not_protected(tmp_path, path):
    assert not protected_path(tmp_path / path)


def test_the_protected_list_names_the_files_the_brief_requires():
    for required in ("**/.env*", "**/.aws/**", "**/.ssh/**", "**/*.pem", "**/.guardtrellis.toml"):
        assert required in PROTECTED


def test_excludes_cover_matching_files_inside_the_root(layers):
    layers.spec("user", {"excludes": ["tests/fixtures/**", "*.snap"]})
    config = layers.load()
    inside = touch(layers.project / "tests" / "fixtures" / "keys.json")
    assert config.is_excluded(inside)
    assert config.exclusion(inside).layer == "user"
    # Relative paths are never excluded: the host's working directory is unknown here.
    assert not config.is_excluded("tests/fixtures/keys.json")
    assert config.is_excluded(touch(layers.project / "a.snap"))
    assert not config.is_excluded(touch(layers.project / "src" / "a.snap"))
    assert not config.is_excluded(touch(layers.project / "src" / "app.py"))


def test_excludes_never_cover_protected_files(layers):
    layers.spec("user", {"excludes": ["**"]})
    config = layers.load()
    for name in (
        ".env",
        "tests/fixtures/.env.test",
        "certs/server.pem",
        ".guardtrellis.toml",
        ".claude/settings.json",
        "fixtures/.ssh/id_rsa",
        "deploy/.ENV",
    ):
        assert not config.is_excluded(touch(layers.project / name)), name
    assert config.is_excluded(touch(layers.project / "src" / "app.py"))


def test_dot_dot_cannot_escape_the_root_or_a_pattern(layers, tmp_path):
    layers.spec("user", {"excludes": ["tests/**"]})
    config = layers.load()
    outside = touch(tmp_path / "outside.txt")
    touch(layers.project / "src" / "app.py")
    assert not config.is_excluded(layers.project / "tests" / ".." / ".." / "outside.txt")
    assert not config.is_excluded("tests/../../outside.txt")
    assert not config.is_excluded(layers.project / "tests" / ".." / "src" / "app.py")
    assert not config.is_excluded(outside)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks")
def test_symlinks_cannot_escape_a_pattern_or_dodge_protection(layers, tmp_path):
    layers.spec("user", {"excludes": ["tests/**"]})
    config = layers.load()
    secret_outside = touch(tmp_path / "home" / ".ssh" / "id_rsa")
    plain_outside = touch(tmp_path / "elsewhere" / "notes.txt")
    env = touch(layers.project / ".env")
    app = touch(layers.project / "src" / "app.py")
    fixtures = layers.project / "tests"
    fixtures.mkdir(exist_ok=True)
    links = {
        "to_ssh": secret_outside,  # outside the root and protected
        "to_outside": plain_outside,  # outside the root
        "to_env": env,  # protected where it leads
        "to_src": app,  # not excluded where it leads
    }
    for name, target in links.items():
        (fixtures / name).symlink_to(target)
        assert not config.is_excluded(fixtures / name), name
    # A symlink named like a credential file is protected by its own name, too.
    (fixtures / ".env").symlink_to(touch(fixtures / "harmless.txt"))
    assert not config.is_excluded(fixtures / ".env")
    assert config.is_excluded(fixtures / "harmless.txt")
    # A directory symlink that leads out of the root.
    (fixtures / "dir").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    assert not config.is_excluded(fixtures / "dir" / "notes.txt")


def test_a_file_swapped_after_resolving_is_never_excluded(layers, monkeypatch):
    # Between resolving the path and checking it, the name came to lead to another file.
    from guardtrellis.config import _paths

    layers.spec("user", {"excludes": ["tests/**"]})
    config = layers.load()
    read = touch(layers.project / "tests" / "read.txt")
    other = touch(layers.project / "tests" / "other.txt")
    assert config.is_excluded(read)
    real = _paths.os.path.realpath

    def swapped(path, *args, **kwargs):
        return str(other) if str(path) == str(read) else real(path, *args, **kwargs)

    monkeypatch.setattr(_paths.os.path, "realpath", swapped)
    assert not config.is_excluded(read)


def test_hard_links_are_never_excluded(layers):
    layers.spec("user", {"excludes": ["tests/**"]})
    config = layers.load()
    env = touch(layers.project / ".env", "SECRET=1")
    linked = layers.project / "tests" / "fixture.txt"
    linked.parent.mkdir()
    os.link(env, linked)
    assert not config.is_excluded(linked)


def test_excludes_are_case_exact_so_tricks_only_scan_more(layers):
    layers.spec("user", {"excludes": ["tests/**"]})
    config = layers.load()
    assert not config.is_excluded(touch(layers.project / "TESTS" / "a.txt"))


def test_bad_paths_are_scanned(layers):
    layers.spec("user", {"excludes": ["**"]})
    config = layers.load()
    assert not config.is_excluded("a\x00b")
    assert not config.is_excluded(b"bytes")  # type: ignore[arg-type]
    assert not config.is_excluded(layers.project / "missing" / ".." / ".." / "..")
    assert not config.is_excluded(layers.project / "src")  # a directory


def test_a_missing_path_is_never_excluded(layers):
    layers.spec("user", {"excludes": ["tests/**"]})
    config = layers.load()
    assert not config.is_excluded(layers.project / "tests" / "gone.txt")
    assert not config.is_excluded(layers.project / "tests" / "no" / "such" / "dir" / "x")


def test_a_link_removed_or_swapped_before_the_check_is_never_excluded(layers, tmp_path):
    # The host read a link to a credential file; by the time the hook checks, a parallel
    # tool call removed the link or put a plain file in its place.
    layers.spec("user", {"excludes": ["tests/**"]})
    config = layers.load()
    secret = touch(tmp_path / "home" / ".aws" / "credentials")
    link = layers.project / "tests" / "x.txt"
    link.parent.mkdir()
    os.link(secret, link)
    assert not config.is_excluded(link)
    link.unlink()
    assert not config.is_excluded(link)
    link.symlink_to(secret)
    assert not config.is_excluded(link)


def test_without_a_project_root_nothing_is_excluded(layers):
    layers.spec("user", {"excludes": ["**"]})
    from guardtrellis.config import load_effective

    config = load_effective(None, managed_file=layers.managed, user_dir=layers.user_dir)
    assert not config.is_excluded(layers.project / "src" / "app.py")


def test_managed_unprotect_lifts_protection_for_named_paths_only(layers):
    layers.spec("user", {"excludes": ["config/**"]})
    example = touch(layers.project / "config" / ".env.example")
    real = touch(layers.project / "config" / ".env")
    assert not layers.load().is_excluded(example)
    layers.write("managed", "[managed]\nunprotect = ['**/.env.example']\n")
    config = layers.load()
    assert config.is_excluded(example)
    assert not config.is_excluded(real)


def test_managed_never_exclude_ignores_case(layers):
    layers.spec("user", {"excludes": ["**"]})
    layers.spec("managed", {"never_exclude": ["src/**"]})
    config = layers.load()
    assert not config.is_excluded(touch(layers.project / "src" / "a.py"))
    assert not config.is_excluded(touch(layers.project / "SRC" / "b.py"))
    assert config.is_excluded(touch(layers.project / "docs" / "c.md"))


def test_user_and_managed_excludes_are_relative_to_the_project_root(layers):
    layers.spec("user", {"excludes": ["vendor/**"]})
    layers.spec("managed", {"excludes": ["build/**"]})
    config = layers.load()
    assert config.is_excluded(touch(layers.project / "vendor" / "lib.js"))
    assert config.is_excluded(touch(layers.project / "build" / "out.js"))
    assert [layer for _, layer in config.excludes] == ["managed", "user"]
