"""git's command-line grammar as self-protection reads it (``hooks._gitargs``): long options
by any unambiguous prefix (several entries when ambiguous, itself when unknown), bundled
short flags, attached or separate values, ``--``, paths git reads from elsewhere, and the
global options before the subcommand."""

from __future__ import annotations

import ntpath
import os

import pytest

from guardtrellis.hooks import _paths
from guardtrellis.hooks._gitargs import parse, parse_global


@pytest.mark.parametrize(
    ("words", "options"),
    [
        (["--hard"], {"--hard"}),
        (["--har"], {"--hard"}),  # a prefix is the option
        (["--h"], {"--hard"}),
        (["--no-r"], {"--no-recurse-submodules", "--no-refresh"}),
        (["--hardly"], {"--hardly"}),  # fits nothing: kept as written
        (["--m"], {"--merge", "--mixed"}),  # ambiguous: all of them
        (["-q"], {"-q"}),
        (["-qp"], {"-q", "-p"}),  # bundled short flags
    ],
)
def test_long_options_resolve_by_prefix(words, options):
    assert parse("reset", words).options == options


@pytest.mark.parametrize(
    ("words", "values", "plain"),
    [
        (["-mwip"], {"-m": ["wip"]}, []),
        (["-m", "wip", "x"], {"-m": ["wip"]}, ["x"]),
        (["--message=wip"], {"--message": ["wip"]}, []),
        (["--message", "wip", "x"], {"--message": ["wip"]}, ["x"]),
        (["--mess", "wip"], {"--message": ["wip"]}, []),
        (["-qmwip"], {"-m": ["wip"]}, []),  # a valued letter takes the rest of the bundle
        (["-m"], {"-m": [""]}, []),  # no value left
        (["--message"], {"--message": [""]}, []),
        (["--keep-index", "x"], {}, ["x"]),  # a flag takes no value
    ],
)
def test_values_attached_or_separate(words, values, plain):
    parsed = parse("stash", words)
    assert parsed.values == values
    assert parsed.plain == plain


def test_words_after_double_dash_are_paths():
    parsed = parse("checkout", ["-f", "main", "--", "-f", ".claude/settings.json"])
    assert parsed.options == {"-f"}
    assert parsed.plain == ["main"]
    assert parsed.dashdash is True
    assert parsed.after == ["-f", ".claude/settings.json"]
    assert parse("checkout", ["main"]).dashdash is False


@pytest.mark.parametrize("word", ["-", "-1", "-12"])
def test_a_dash_or_a_number_is_a_plain_word(word):
    assert parse("checkout", [word]).plain == [word]


def test_a_bare_double_dash_prefix_is_not_an_option():
    parsed = parse("checkout", ["--", "x"])
    assert parsed.options == set() and parsed.after == ["x"]


@pytest.mark.parametrize(
    ("sub", "words", "unseen"),
    [
        ("checkout", ["--pathspec-from-file=list"], True),
        ("restore", ["--pathspec-from-f", "list"], True),
        ("checkout-index", ["--stdin"], True),
        ("update-index", ["--stdin"], True),
        ("sparse-checkout", ["set", "--stdin"], True),
        ("rm", ["--stdin"], False),
        ("checkout", ["."], False),
    ],
)
def test_paths_from_a_file_or_stdin_are_unseen(sub, words, unseen):
    assert parse(sub, words).unseen is unseen


def test_an_unknown_subcommand_takes_no_values():
    parsed = parse("frobnicate", ["-x", "y", "--z", "w"])
    assert parsed.options == {"-x", "--z"} and parsed.plain == ["y", "w"]


def test_has_answers_for_any_name():
    parsed = parse("reset", ["--hard"])
    assert parsed.has("--soft", "--hard") and not parsed.has("--soft")


# --- Global options ------------------------------------------------------------------------


def test_global_options_set_the_directory_repository_and_work_tree(tmp_path):
    base = str(tmp_path)
    found = parse_global(
        [
            "-C",
            "a",
            "-C",
            "b",
            "--git-dir=../g",
            "--work-tree",
            "w",
            "--no-pager",
            "reset",
            "--hard",
        ],
        base,
        {},
    )
    assert found.directory == os.path.join(base, "a", "b")
    assert found.git_dir == os.path.join(base, "a", "g")
    assert found.work_tree == os.path.join(base, "a", "b", "w")
    assert found.rest == ["reset", "--hard"]


def test_global_paths_expand_the_home_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    found = parse_global(["-C", "~/repo", "status"], "/", {})
    assert found.directory == str(tmp_path / "home" / "repo")


def test_on_windows_the_home_directory_is_homes_when_set(tmp_path, monkeypatch):
    """Python on Windows reads %USERPROFILE% for ``~``; the shell and git read $HOME."""
    monkeypatch.setattr(os.path, "expanduser", ntpath.expanduser)
    monkeypatch.setattr(_paths, "_WINDOWS", True)
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "profile"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    found = parse_global(["-C", "~/repo", "status"], "/", {})
    assert found.directory == str(tmp_path / "home" / "repo")


def test_command_line_configuration_is_kept_in_order(tmp_path):
    found = parse_global(
        [
            "-c",
            "Core.HooksPath=/x",
            "-c",
            "core.bare",
            "--config-env=alias.x=AX",
            "--config-env",
            "a.b=MISSING",
            "status",
        ],
        str(tmp_path),
        {"AX": "!rm -rf .claude"},
    )
    assert found.config == [
        ("core.hookspath", "/x"),
        ("core.bare", "true"),  # a key without a value is true
        ("alias.x", "!rm -rf .claude"),
        ("a.b", None),  # not set by the command: unknown
    ]


def test_config_env_splits_at_the_last_equals_sign_as_git_does(tmp_path):
    # git --config-env='url.a=b.insteadof=V' sets the key "url.a=b.insteadof" (git 2.43).
    found = parse_global(
        ["--config-env", "url.a=b.insteadOf=V", "status"], str(tmp_path), {"V": "x"}
    )
    assert found.config == [("url.a=b.insteadof", "x")]


def test_a_valued_global_option_without_its_value_ends_the_globals(tmp_path):
    found = parse_global(["--no-pager", "-C"], str(tmp_path), {})
    assert found.directory == str(tmp_path) and found.rest == []


def test_the_subcommand_ends_the_globals(tmp_path):
    found = parse_global(["status", "-C", "x"], str(tmp_path), {})
    assert found.directory == str(tmp_path) and found.rest == ["status", "-C", "x"]
