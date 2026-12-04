"""Self-protection reads a huge command in linear time, and stops within its time (wave 3).

A 1M-character command of short words took 20 s, close to the hook's deadline: every word
was resolved and matched in full. Now a word is checked in full only when its last name
could complete a protected path (_selfprotect._checker), the shell's tokenizer is linear,
and reading stops after SHELL_SECONDS: a command not read by then is denied."""

from __future__ import annotations

import os
import random
import re
import shlex
import time
from pathlib import Path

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


def test_the_checker_agrees_with_the_full_check(home):
    """Every sample, its variants, what lies under it and the sample named from its own
    directory: the checker and ``protected`` give the same code, and every sample is
    protected. Breaking _LAST_NAMES, the link test or the directory test fails here."""
    extra = tuple(_paths.forms(str(home / "opt" / "gtbin"), None))
    check = _selfprotect._checker(extra)
    cwd = str(home / "proj")
    for sample in [*SAMPLES, "~/opt/gtbin/bin/x"]:
        path = _paths.expand(sample)
        assert _agree(check, path, cwd, extra), sample
        for variant in VARIANTS:
            _agree(check, variant(path), cwd, extra)
        _agree(check, path + "/junk", cwd, extra)
        absolute = os.path.normpath(os.path.join(cwd, path))
        _agree(check, os.path.basename(absolute), os.path.dirname(absolute), extra)
        _agree(check, "junk", absolute, extra)
    for other in OTHERS:
        assert _agree(check, _paths.expand(other), cwd, extra) is None, other


def test_the_checker_follows_links(home):
    (home / "proj" / "notes").symlink_to(home / ".claude" / "settings.json")
    (home / "proj" / "cfg").symlink_to(home / ".codex")
    check = _selfprotect._checker(())
    cwd = str(home / "proj")
    assert _agree(check, "notes", cwd) == CODE
    assert _agree(check, "cfg/x", cwd) == CODE
    assert _agree(check, "x", str(home / "proj" / "cfg")) == CODE
    assert _agree(check, "plain", cwd) is None


def test_the_tokenizer_reads_lines_as_shlex_does():
    """``_shell._tokens`` is linear; shlex (POSIX, operators split, blanks only) is the
    reference, malformed lines included (both fall back to the plain split)."""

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
        assert _shell._tokens(line) == reference(line), repr(line)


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
}


@pytest.mark.parametrize("shape", list(SHAPES))
def test_a_huge_command_is_decided_quickly(home, shape):
    """Under 2 s here; the bound is generous for slower machines. Before wave 3 these took
    20 s to minutes."""
    command = SHAPES[shape](1_000_000)
    start = time.perf_counter()
    _selfprotect.inspect("Bash", {"command": command}, cwd=str(home / "proj"))
    assert time.perf_counter() - start < 8


def test_words_are_cheap_without_the_time_limit(home, monkeypatch):
    """The checker itself is linear: with no time limit, 333k unique words are read in
    full and allowed (20 s before wave 3; about 2 s here)."""
    monkeypatch.setattr(_selfprotect, "SHELL_SECONDS", 600.0)
    start = time.perf_counter()
    assert _selfprotect.inspect("Bash", {"command": _unique(1_000_000)}, cwd=str(home)) is None
    assert time.perf_counter() - start < 12


def test_a_command_not_read_in_time_is_denied(home, monkeypatch):
    assert _selfprotect.inspect("Bash", {"command": "ls -la"}, cwd=str(home)) is None
    monkeypatch.setattr(_selfprotect, "SHELL_SECONDS", -1.0)
    assert _selfprotect.inspect("Bash", {"command": "ls -la"}, cwd=str(home)) == CODE
    assert _selfprotect.inspect("Bash", {"command": "ls", "description": "x"}, cwd=None) == CODE


def test_reading_a_git_index_is_not_billed(home, monkeypatch):
    """A big repository's index takes long to read; that time is not the command's, so
    ``git checkout main && ls`` is never denied for it."""
    repo = home / "repo"
    (repo / ".git").mkdir(parents=True)
    real = _gitindex.report

    def slow(*args, **kwargs):
        time.sleep(0.5)
        return real(*args, **kwargs)

    monkeypatch.setattr(_gitindex, "report", slow)
    monkeypatch.setattr(_selfprotect, "SHELL_SECONDS", 0.3)
    assert (
        _selfprotect.inspect("Bash", {"command": "git checkout main && ls"}, cwd=str(repo)) is None
    )
