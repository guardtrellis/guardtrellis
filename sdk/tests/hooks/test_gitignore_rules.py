"""Whether git ignores an untracked path (``hooks._gitignore.ignored``), read without git,
against hand-made repositories: the gitignore(5) pattern rules, where git reads rules from
and in which order, and the answer None where it cannot be told."""

from __future__ import annotations

import ntpath
import os
from pathlib import Path

import pytest

from guardtrellis.hooks import _gitignore, _paths


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    root = tmp_path / "work"
    (root / ".git" / "info").mkdir(parents=True)
    return root


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def value(path: Path) -> str:
    """A path as ``git config`` writes it: a backslash (Windows) escaped."""
    return str(path).replace("\\", "\\\\")


@pytest.mark.parametrize(
    ("rules", "path", "expected"),
    [
        ("*.json\n", ".claude/settings.local.json", True),
        ("*.json\n", ".claude/settings.local.yaml", False),
        ("settings.local.json\n", ".claude/settings.local.json", True),  # unanchored: any depth
        ("/settings.local.json\n", ".claude/settings.local.json", False),  # anchored at the root
        (".claude/settings.local.json\n", ".claude/settings.local.json", True),
        ("claude/settings.local.json\n", ".claude/settings.local.json", False),
        ("/.claude/*.json\n", ".claude/settings.local.json", True),
        ("*.json\n!settings.local.json\n", ".claude/settings.local.json", False),  # last wins
        ("!settings.local.json\n*.json\n", ".claude/settings.local.json", True),
        (".claude/\n", ".claude/settings.local.json", True),  # an ignored directory
        (".claude/\n!.claude/settings.local.json\n", ".claude/settings.local.json", True),
        ("settings.local.json/\n", ".claude/settings.local.json", False),  # directories only
        ("**/settings.local.json\n", "a/b/.claude/settings.local.json", True),
        ("**/settings.local.json\n", "settings.local.json", True),
        (".claude/**\n", ".claude/x/settings.local.json", True),
        ("a/**/b.json\n", "a/b.json", True),
        ("a/**/b.json\n", "a/x/y/b.json", True),
        ("a/**/b.json\n", "c/a/x/b.json", False),
        ("x**/b.json\n", "x/y/b.json", False),  # ** not after a slash is a plain *
        ("settings.?ocal.json\n", ".claude/settings.local.json", True),
        ("settings.?ocal.json\n", ".claude/settings./ocal.json", False),
        ("*.jso[mn]\n", ".claude/settings.local.json", True),
        ("*.jso[!n]\n", ".claude/settings.local.json", False),
        ("*.jso[!m]\n", ".claude/settings.local.json", True),
        ("*.js[]on\n", ".claude/settings.local.js]on", False),  # "[]" opens no class
        ("*.js[on\n", ".claude/settings.local.js[on", True),  # an unclosed "[" is literal
        ("x[\\a].json\n", "xa.json", True),  # a backslash in a class escapes the next character
        ("x[\\a].json\n", "xX.json", False),
        ("\\!x.json\n", "!x.json", True),  # an escaped "!" is literal
        ("\\#x.json\n", "#x.json", True),
        ("#x.json\n", "#x.json", False),  # a comment
        ("x\\*.json\n", "x*.json", True),
        ("x\\*.json\n", "xy.json", False),
        ("x.json   \n", "x.json", True),  # trailing spaces are dropped
        ("x.json\\ \n", "x.json ", True),  # unless escaped
        ("x.json\r\n", "x.json", True),
        ("\n\n/\n!\n", "x.json", False),  # empty patterns match nothing
    ],
)
def test_patterns_follow_gitignore(repo, rules, path, expected):
    write(repo / ".gitignore", rules)
    assert _gitignore.ignored(str(repo), path) is expected


def test_a_nested_gitignore_applies_below_its_own_directory(repo):
    write(repo / "sub" / ".gitignore", "/local.json\n")
    assert _gitignore.ignored(str(repo), "sub/local.json") is True
    assert _gitignore.ignored(str(repo), "local.json") is False
    assert _gitignore.ignored(str(repo), "sub/deeper/local.json") is False
    assert _gitignore.ignored(str(repo), "subway/local.json") is False


def test_a_deeper_gitignore_overrides_the_root(repo):
    write(repo / ".gitignore", "*.json\n")
    write(repo / "keep" / ".gitignore", "!*.json\n")
    assert _gitignore.ignored(str(repo), "keep/a.json") is False
    assert _gitignore.ignored(str(repo), "other/a.json") is True


def test_info_exclude_and_the_global_excludes_file_are_read(repo):
    write(repo / ".git" / "info" / "exclude", "from-info.json\n")
    write(Path(os.environ["XDG_CONFIG_HOME"]) / "git" / "ignore", "from-global.json\n")
    assert _gitignore.ignored(str(repo), "from-info.json") is True
    assert _gitignore.ignored(str(repo), "from-global.json") is True
    write(repo / ".gitignore", "!from-global.json\n")  # the work tree's rules come last
    assert _gitignore.ignored(str(repo), "from-global.json") is False


@pytest.mark.parametrize(
    "config",
    [
        "[core]\n\texcludesFile = {path}\n",
        '[core]\n\texcludesfile = "{path}" ; a comment\n',
        "[Core] excludesFile={path}\n",
        "[user]\n\tname = x\n[core]\n\tbare = false\n\texcludesFile = {path}\n",
    ],
)
def test_core_excludes_file_in_the_repository_config_names_the_rules(repo, tmp_path, config):
    rules = tmp_path / "my ignore"
    write(rules, "named.json\n")
    write(repo / ".git" / "config", config.format(path=value(rules)))
    assert _gitignore.ignored(str(repo), "named.json") is True


def test_a_windows_path_in_the_config_is_read_as_git_writes_it(repo):
    """``git config core.excludesFile C:\\Users\\x`` writes each backslash escaped (git
    refuses a config holding ``\\U``)."""
    write(repo / ".git" / "config", "[core]\n\texcludesFile = C:\\\\Users\\\\x\\\\my rules\n")
    assert _gitignore._excludes_file(str(repo / ".git"))[0] == "C:\\Users\\x\\my rules"


def test_the_last_config_that_sets_the_excludes_file_wins(repo, tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    write(first, "a.json\n")
    write(second, "b.json\n")
    write(Path(os.environ["HOME"]) / ".gitconfig", f"[core]\nexcludesFile = {value(first)}\n")
    write(repo / ".git" / "config", f"[core]\nexcludesFile = {value(second)}\n")
    assert _gitignore.ignored(str(repo), "b.json") is True
    assert _gitignore.ignored(str(repo), "a.json") is False


def test_the_global_config_in_xdg_is_read(repo, tmp_path):
    rules = tmp_path / "xdg-rules"
    write(rules, "x.json\n")
    write(
        Path(os.environ["XDG_CONFIG_HOME"]) / "git" / "config",
        f"[core]\nexcludesFile = {value(rules)}\n",
    )
    assert _gitignore.ignored(str(repo), "x.json") is True


def test_on_windows_the_global_config_is_read_from_home(repo, tmp_path, monkeypatch):
    """git on Windows reads ~/.gitconfig and ``~`` in core.excludesFile from $HOME, where
    Python's ``~`` is %USERPROFILE%."""
    monkeypatch.setattr(os.path, "expanduser", ntpath.expanduser)
    monkeypatch.setattr(_paths, "_WINDOWS", True)
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "profile"))
    write(tmp_path / "home-rules", "x.json\n")
    write(Path(os.environ["HOME"]) / ".gitconfig", "[core]\nexcludesFile = ~/../home-rules\n")
    assert _gitignore.ignored(str(repo), "x.json") is True


def test_a_key_only_counts_in_the_core_section(repo, tmp_path):
    rules = tmp_path / "rules"
    write(rules, "x.json\n")
    write(
        repo / ".git" / "config",
        f"[other]\nexcludesFile = {value(rules)}\n[core]\nexcludesFileX = {value(rules)}\n",
    )
    assert _gitignore.ignored(str(repo), "x.json") is False


def test_a_value_holding_an_equals_sign_is_kept_whole(repo, tmp_path):
    rules = tmp_path / "a=b"
    write(rules, "x.json\n")
    write(repo / ".git" / "config", f"[core]\nexcludesFile = {value(rules)}\n")
    assert _gitignore.ignored(str(repo), "x.json") is True


@pytest.mark.parametrize("header", ["[include]", '[includeIf "gitdir:~/x/"]', "[INCLUDE]"])
def test_an_include_makes_an_unmatched_path_unknown(repo, header):
    write(repo / ".git" / "config", f"{header}\n\tpath = other\n")
    assert _gitignore.ignored(str(repo), "x.json") is None
    write(repo / ".gitignore", "x.json\n")
    assert _gitignore.ignored(str(repo), "x.json") is True  # a match still decides


def test_a_linked_worktree_reads_the_common_directorys_rules(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "home" / ".config"))
    common = tmp_path / "main" / ".git"
    worktree_git = common / "worktrees" / "wt"
    worktree_git.mkdir(parents=True)
    write(worktree_git / "commondir", "../..\n")
    write(common / "info" / "exclude", "shared.json\n")
    root = tmp_path / "wt"
    write(root / ".git", f"gitdir: {worktree_git}\n")
    assert _gitignore.ignored(str(root), "shared.json") is True
    assert _gitignore.ignored(str(root), "other.json") is False


def test_a_relative_gitdir_pointer_is_read_from_the_work_tree(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "home" / ".config"))
    (tmp_path / "store" / "info").mkdir(parents=True)
    write(tmp_path / "store" / "info" / "exclude", "x.json\n")
    root = tmp_path / "wt"
    write(root / ".git", "gitdir: ../store\n")
    assert _gitignore.ignored(str(root), "x.json") is True


def test_no_repository_or_an_unreadable_rules_file_is_unknown(repo, tmp_path):
    assert _gitignore.ignored(str(tmp_path / "nowhere"), "x.json") is None
    (repo / ".gitignore").mkdir()  # not a regular file
    assert _gitignore.ignored(str(repo), "x.json") is None


def test_rules_that_are_not_utf8_are_still_read(repo):
    (repo / ".gitignore").write_bytes(b"\xff\xfe-junk\nx.json\n")
    assert _gitignore.ignored(str(repo), "x.json") is True


def test_a_path_is_taken_with_its_separators_and_slashes_trimmed(repo):
    write(repo / ".gitignore", "/a/x.json\n")
    assert _gitignore.ignored(str(repo), "/a/x.json/") is True
    assert _gitignore.ignored(str(repo), os.path.join("a", "x.json")) is True
