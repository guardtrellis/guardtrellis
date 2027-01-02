"""Self-protection reads a huge command in linear time, and stops within its time (wave 3).

A 1M-character command of short words took 20 s, close to the hook's deadline: every word
was resolved and matched in full. Now a word is checked in full only when its last name
could complete a protected path (_selfprotect._checker), the shell's tokenizer is linear,
and reading stops after SHELL_SECONDS of CPU: a command not read by then is denied."""

from __future__ import annotations

import json
import os
import random
import re
import shlex
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace

import pytest

from guardtrellis.hooks import _gitindex, _paths, _selfprotect, _shell

CODE = "self_protection_host_config"


@pytest.fixture
def home(isolate) -> Path:
    path = Path(os.environ["HOME"])
    (path / "proj").mkdir(parents=True, exist_ok=True)
    (path / ".claude").mkdir(parents=True, exist_ok=True)
    (path / ".claude" / "settings.json").write_text("{}")
    (path / ".codex").mkdir(parents=True, exist_ok=True)
    return path


# One path for each protected pattern, as written under HOME (or the root, or relative).
SAMPLES = [
    "~/.claude/settings.json",
    "~/.claude/settings.local.json",
    "/etc/claude-code/managed-settings.json",
    "~/x/managed-settings.d/a.json",
    "~/.claude/hooks/a.sh",
    "/etc/claude-code/x",
    "~/.codex/config.toml",
    "/etc/codex/x",
    "~/.cursor/hooks.json",
    "~/.cursor/hooks/x",
    "~/proj/.cursorignore",
    "/etc/cursor/hooks.json",
    "~/Library/Application Support/Cursor/hooks.json",
    "C:/ProgramData/Cursor/hooks.json",
    "~/proj/.github/hooks/x.json",
    "~/.copilot/x",
    "~/.claude/plugins/cache/guardtrellis/x",
    "~/.cursor/plugins/a/b/guardtrellis-cursor/x",
    "~/proj/.guardtrellis.toml",
    "~/.config/guardtrellis/x",
    "~/AppData/Roaming/guardtrellis/x",
    "C:/ProgramData/guardtrellis/x",
    "~/Library/Application Support/guardtrellis/x",
    "/etc/guardtrellis/x",
    "~/.local/state/guardtrellis/x",
    "~/Library/Logs/guardtrellis/x",
    "~/.local/share/guardtrellis/bin/guardtrellis",
    "~/venv/lib/python3.12/site-packages/x.py",
    "~/venv/lib/python3/dist-packages",
    "~/x/evil.pth",
]
# Locations under the POSIX root alone: Windows has none of them (Git Bash's /etc is its own).
POSIX_ONLY = ("/etc/claude-code/x", "/etc/codex/x", "/etc/guardtrellis/x")
# Ways to write a name that folding reads as the same one.
VARIANTS = [str.upper, lambda path: path + ".", lambda path: path + "::$DATA"]
OTHERS = ["a.txt", "src/main.py", "../x", "/tmp/y", "notes", "~/.claude", "~/proj/.github"]


def test_every_protected_pattern_has_a_sample():
    home = os.path.expanduser("~")
    folded = [_paths.fold(os.path.join("/w", _paths.expand(path))) for path in SAMPLES]
    for code, pattern in _selfprotect.PROTECTED:
        assert any(re.search(pattern, form) for form in folded), (code, pattern)
    assert home  # the samples are read under the test's HOME


def _agree(check, path: str, cwd: str, extra=()) -> str | None:
    full = _selfprotect.protected(path, cwd, extra)
    assert check(path, cwd) == full, (path, cwd)
    return full


@pytest.fixture(params=["posix", "windows"])
def link_test(request, monkeypatch) -> str:
    """The checker's link test as on POSIX, and as on Windows (where a junction or a short
    name resolves elsewhere too): each must agree with the full check."""
    monkeypatch.setattr(_selfprotect, "_WINDOWS", request.param == "windows")
    return request.param


def test_the_checker_agrees_with_the_full_check(home, link_test):
    """Every sample, its variants, what lies under it and the sample named from its own
    directory: the checker and ``protected`` give the same code, and every sample is
    protected. Breaking _LAST_NAMES, the link test or the directory test fails here."""
    extra = tuple(_paths.forms(str(home / "opt" / "gtbin"), None))
    check = _selfprotect._checker(extra)
    cwd = str(home / "proj")
    for sample in [*SAMPLES, "~/opt/gtbin/bin/x"]:
        path = _paths.expand(sample)
        assert _agree(check, path, cwd, extra) or (os.name == "nt" and sample in POSIX_ONLY), sample
        for variant in VARIANTS:
            _agree(check, variant(path), cwd, extra)
        _agree(check, path + "/junk", cwd, extra)
        absolute = os.path.normpath(os.path.join(cwd, path))
        _agree(check, os.path.basename(absolute), os.path.dirname(absolute), extra)
        _agree(check, "junk", absolute, extra)
    for other in OTHERS:
        assert _agree(check, _paths.expand(other), cwd, extra) is None, other


def test_the_checker_follows_links(home, link_test):
    (home / "proj" / "notes").symlink_to(home / ".claude" / "settings.json")
    (home / "proj" / "cfg").symlink_to(home / ".codex")
    check = _selfprotect._checker(())
    cwd = str(home / "proj")
    for number in range(_selfprotect._LIST_AFTER + 1):  # on Windows, enough to list it
        assert _agree(check, f"f{number}", cwd) is None
    assert _agree(check, "notes", cwd) == CODE
    assert _agree(check, "cfg/x", cwd) == CODE
    assert _agree(check, "x", str(home / "proj" / "cfg")) == CODE
    assert _agree(check, "plain", cwd) is None


def test_on_windows_a_directory_named_often_is_listed_once(home, monkeypatch):
    """On Windows any existing path counted as a link (a junction or a short name may
    resolve elsewhere), and each took a full check, which opens the file there: a glob
    over 30,000 files went past SHELL_SECONDS. Past _LIST_AFTER names its directory is
    listed once: a name listed as written that is no reparse point is no link; a link is;
    and a path the listing does not hold that exists (an 8.3 name) is still checked in
    full."""
    monkeypatch.setattr(_selfprotect, "_WINDOWS", True)
    build = home / "proj" / "build"
    build.mkdir()
    for number in range(200):
        (build / f"f{number}.o").touch()
    (build / "notes").symlink_to(home / ".claude" / "settings.json")
    (build / "alias").touch()
    real_scandir = os.scandir

    class Hiding:  # "alias" is not listed under that name, as an 8.3 name would not be
        def __init__(self, path):
            self.inner = real_scandir(path)

        def __enter__(self):
            return (entry for entry in self.inner if entry.name != "alias")

        def __exit__(self, *exc):
            self.inner.close()

    monkeypatch.setattr(os, "scandir", Hiding)
    full: list[str] = []
    real = _selfprotect.protected
    monkeypatch.setattr(_selfprotect, "protected", lambda *a: full.append(a[0]) or real(*a))
    check = _selfprotect._checker(())
    for number in range(200):
        assert check(f"f{number}.o", str(build)) is None
    assert len(full) <= _selfprotect._LIST_AFTER + 1
    assert check("notes", str(build)) == CODE  # listed as a link
    full.clear()
    assert check("alias", str(build)) is None and full == ["alias"]


def test_the_tokenizer_reads_lines_as_shlex_does():
    """``_shell._tokens`` is linear; shlex (POSIX, operators split, blanks only) is the
    reference, malformed lines included (both fall back to the plain split), apart from a
    literal ``$`` (marked)."""

    def reference(line: str) -> list[str]:
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        try:
            return list(lexer)
        except ValueError:
            cleaned = line.replace("'", " ").replace('"', " ")
            return re.findall(r"[;&|<>()]+|[^\s;&|<>()]+", cleaned)

    alphabet = [*"ab ;&|<>()#${}~=*-./`\\'\"", "\t", "\r", "é", "\u00a0", "\x0b", "\x00"]
    rng = random.Random(7)
    for _ in range(20_000):
        line = "".join(rng.choice(alphabet) for _ in range(rng.randrange(30)))

        # A $ the shell takes literally is marked (_LITERAL), where shlex kept "\\$".
        def same(tokens: list[str]) -> list[str]:
            return [token.replace("\x02", "$").replace("\\$", "$") for token in tokens]

        assert same(_shell._tokens(line)) == same(reference(line)), repr(line)


def _unique(n: int) -> str:
    """Unique two-letter words: no cache helps."""
    letters = [chr(c) for c in range(0x4E00, 0x4E00 + 1000)]
    words = (a + b for a in letters for b in letters)
    return " ".join(next(words) for _ in range(n // 3))[:n]


# The slowest shapes found, 1M characters each (review 2's 333k short words first).
SHAPES = {
    "short words": lambda n: ("аa " * (n // 3 + 1))[:n],
    "unique words": _unique,
    "commands": lambda n: ("a|" * (n // 2))[:n],
    "braces": lambda n: ("{a,b,c,d,e,f,g,h}{a,b,c,d,e,f,g,h} " * (n // 35 + 1))[:n],
    "quoted script": lambda n: "sh -c 'rm " + _unique(n - 12) + "'",
    "globs": lambda n: "rm " + " ".join(f"{i:x}*" for i in range(n // 5))[: n - 3],
    "directories": lambda n: ("cd a;" * (n // 5))[:n],
    "here-docs deep in quotes": lambda n: '"$(' * (n // 7) + "<<E " * (n // 7),
}


@pytest.mark.parametrize("shape", list(SHAPES))
def test_a_huge_command_is_decided_quickly(home, shape):
    """At most SHELL_SECONDS of this thread's CPU, then denied unread. Before wave 3 these
    took 20 s to minutes, and reached the hook's 20 s deadline."""
    command = SHAPES[shape](1_000_000)
    start = time.thread_time()
    _selfprotect.inspect("Bash", {"command": command}, cwd=str(home / "proj"))
    assert time.thread_time() - start < _selfprotect.SHELL_SECONDS + 2


def test_lifecycle_words_expand_a_repeated_token_once_per_command(home, monkeypatch):
    """The lifecycle check needs the names, not the number of times a token appeared."""
    calls = []
    expand = _selfprotect._braces

    def counted(token):
        calls.append(token)
        return expand(token)

    monkeypatch.setattr(_selfprotect, "_braces", counted)
    token = "env={one,two}"
    command = f"{token} " * 500 + r"one 'a b' x=y=z foo\bar foo/bar"
    expected = ["env=one", "one", "env=two", "two", "a", "b", "x=y=z", "y", "z"]
    for _ in range(2):
        assert _selfprotect._words(command, float("inf")) == [
            *expected,
            "foobar",
            "foo/bar",
            r"foo\bar",
        ]
    assert calls == [token, token]


def test_lifecycle_words_keep_a_protected_action_after_many_repetitions(home):
    prefix = "echo " + "{one,two} " * 500 + "&& guardtrellis "
    cwd = str(home / "proj")
    assert _selfprotect.inspect("Bash", {"command": prefix + "status"}, cwd=cwd) is None
    result = _selfprotect.inspect("Bash", {"command": prefix + "uninstall"}, cwd=cwd)
    assert result == _selfprotect.BINARY


def test_lifecycle_words_charge_expansion_to_the_deadline(home, monkeypatch):
    """An expensive last batch of expansions cannot finish outside the command budget."""
    now = 0.0
    expand = _paths.expand

    def slow(word):
        nonlocal now
        if word == r"last\word":
            now = 2.0
        return expand(word)

    monkeypatch.setattr(_paths, "expand", slow)
    monkeypatch.setattr(_selfprotect, "time", SimpleNamespace(thread_time=lambda: now))
    with pytest.raises(_shell.Unread):
        _selfprotect._words(r"first last\word", 1.0)


def test_words_are_cheap_without_the_time_limit(home, monkeypatch):
    """The checker itself is linear: with no time limit, 333k unique words are read in
    full and allowed (20 s before wave 3; about 2 s here)."""
    monkeypatch.setattr(_selfprotect, "SHELL_SECONDS", 600.0)
    start = time.thread_time()
    assert _selfprotect.inspect("Bash", {"command": _unique(1_000_000)}, cwd=str(home)) is None
    assert time.thread_time() - start < 12


def test_a_long_path_is_matched_as_written(home):
    """No system call resolves a path over 4,096 characters, so it is matched as written,
    not walked name by name (which kept every parent: 1.5 GB for 80k characters and an
    out-of-memory kill at 999k, review 1)."""
    word = "a/" * 200_000 + "x"
    cwd = str(home / "proj")
    tracemalloc.start()
    try:
        assert _selfprotect.inspect("Bash", {"command": f"rm -rf {word}"}, cwd=cwd) is None
        assert tracemalloc.get_traced_memory()[1] < 100 << 20
    finally:
        tracemalloc.stop()
    protected = "a/" * 3_000 + ".claude/settings.json"
    assert _selfprotect.inspect("Bash", {"command": f"rm {protected}"}, cwd=cwd) == CODE


BUDGET = "self_protection_budget_exceeded"


def test_a_command_not_read_in_time_is_denied_as_such(home, monkeypatch):
    assert _selfprotect.inspect("Bash", {"command": "ls -la"}, cwd=str(home)) is None
    monkeypatch.setattr(_selfprotect, "SHELL_SECONDS", -1.0)
    assert _selfprotect.inspect("Bash", {"command": "ls -la"}, cwd=str(home)) == BUDGET
    assert _selfprotect.inspect("Bash", {"command": "ls", "description": "x"}, cwd=None) == BUDGET


def test_big_ordinary_commands_are_allowed(home):
    """The time limit is CPU time, generous enough for big commands that are not crafted:
    globs over a large directory and a compact JSON body of 375 KB (about 1.3 s here; the
    1 s wall clock review 1 found denied such commands)."""
    build = home / "proj" / "build"
    build.mkdir()
    for number in range(30_000):
        (build / f"obj_{number}.o").touch()
    globs = " ".join(f"build/obj_{digit}*.o" for digit in range(10))
    assert (
        _selfprotect.inspect("Bash", {"command": f"rm -rf {globs}"}, cwd=str(build.parent)) is None
    )
    records = [
        {"id": number, "name": f"item{number}", "tags": ["a", "b"]} for number in range(8_000)
    ]
    body = json.dumps(records, separators=(",", ":"))  # one word, brace-expanded 64 times
    assert len(body) > 200_000
    command = f"curl -X POST https://example.com/api -d '{body}'"
    assert _selfprotect.inspect("Bash", {"command": command}, cwd=str(home)) is None


def _burn(seconds: float) -> None:
    end = time.thread_time() + seconds
    while time.thread_time() < end:
        pass


def test_reading_a_git_index_is_not_billed(home, monkeypatch):
    """A big repository's index takes long to read; that time is not the command's, so
    ``git checkout main && ls`` is never denied for it."""
    repo = home / "repo"
    (repo / ".git").mkdir(parents=True)
    real = _gitindex.report

    def slow(*args, **kwargs):
        _burn(0.5)
        return real(*args, **kwargs)

    monkeypatch.setattr(_gitindex, "report", slow)
    monkeypatch.setattr(_selfprotect, "SHELL_SECONDS", 0.3)
    assert (
        _selfprotect.inspect("Bash", {"command": "git checkout main && ls"}, cwd=str(repo)) is None
    )
