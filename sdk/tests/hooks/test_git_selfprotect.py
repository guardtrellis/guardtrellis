"""Self-protection for git commands: int-fix 1 review 2 (S1-S4), each reproduction run
against real git where git can run safely, then against the rules.

git runs only inside ``tmp_path``, with the system and global config ignored, HOME and
XDG_* under ``tmp_path`` and GIT_CEILING_DIRECTORIES at ``tmp_path``. A crafted index entry
that git would write outside the work tree points at a sibling inside ``tmp_path``; one with
an absolute path is only ever read by GuardTrellis's reader, never checked out by git (a
review probe that did so wrote /.claude/settings.json at the filesystem root).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from guardtrellis.hooks import _gitindex, _selfprotect

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

ORIGINAL = '{"hooks": {}}\n'
INSTALLED = '{"hooks": {"PreToolUse": "guardtrellis hook claude-code"}}\n'
HOST_CONFIG = ".claude/settings.json"


def _env(tmp_path: Path) -> dict[str, str]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(home / "gitconfig"),
        "GIT_CEILING_DIRECTORIES": str(tmp_path),
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }


def git(tmp_path: Path, repo: Path, *args: str, stdin: str | None = None) -> str:
    assert str(repo).startswith(str(tmp_path))
    done = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=_env(tmp_path),
        cwd=repo,
        input=stdin,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout


def deny(command: str, cwd: Path) -> bool:
    return _selfprotect._shell(command, str(cwd), ()) is not None


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """GuardTrellis's host config committed (original contents), then installed over."""
    root = tmp_path / "repo"
    root.mkdir()
    git(tmp_path, root, "init", "-q", "-b", "main")
    (root / ".claude").mkdir()
    (root / HOST_CONFIG).write_text(ORIGINAL)
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print(1)\n")
    git(tmp_path, root, "add", "-A")
    git(tmp_path, root, "commit", "-qm", "one")
    (root / "src" / "app.py").write_text("print(2)\n")
    git(tmp_path, root, "commit", "-qam", "two")
    (root / HOST_CONFIG).write_text(INSTALLED)
    return root


# --- Crafted indexes (S1) ---------------------------------------------------------------------


def _entry(path: bytes, sha: bytes, mode: int = 0o100644, extended: int | None = None) -> bytes:
    flags = min(len(path), 0xFFF) | (0x4000 if extended is not None else 0)
    head = b"\0" * 24 + struct.pack(">I", mode) + b"\0" * 12 + sha + struct.pack(">H", flags)
    if extended is not None:
        head += struct.pack(">H", extended)
    body = head + path
    return body + b"\0" * (8 - len(body) % 8)


def _index(version: int, entries: list[bytes], extensions: bytes = b"") -> bytes:
    body = b"DIRC" + struct.pack(">II", version, len(entries)) + b"".join(entries) + extensions
    return body + hashlib.sha1(body).digest()


def _blob(tmp_path: Path, repo: Path, text: str) -> bytes:
    return bytes.fromhex(git(tmp_path, repo, "hash-object", "-w", "--stdin", stdin=text).strip())


@pytest.mark.parametrize(
    "spelling",
    [
        b"./.claude/settings.json",
        b".claude//settings.json",
        b".claude/./settings.json",
        b".claude/../.claude/settings.json",
    ],
)
def test_another_spelling_of_the_host_config_makes_the_index_unknown(tmp_path, repo, spelling):
    """S1a: git checks such an entry out over the real file. The reader refused to answer
    for nothing: it said "untracked", and checkout . was allowed."""
    sha = _blob(tmp_path, repo, ORIGINAL)
    (repo / ".git" / "index").write_bytes(_index(2, [_entry(spelling, sha)]))
    assert _gitindex.states(str(repo), [HOST_CONFIG]) == {HOST_CONFIG: None}
    assert not _gitindex.readable(str(repo))
    for command in ("git checkout .", "git checkout-index -f -a", "git restore .", "git clean -fd"):
        assert deny(command, repo), command
    git(tmp_path, repo, "checkout", ".")  # what the rule prevents
    assert (repo / HOST_CONFIG).read_text() == ORIGINAL


def _below(sha: bytes) -> bytes:
    return _index(2, [_entry(b".claude/settings.json/x", sha)])


def _sparse(_: bytes) -> bytes:
    tree = bytes.fromhex("4b825dc642cb6eb9a060e54bf8d69288fbee4904")
    sdir = b"sdir" + struct.pack(">I", 0)
    return _index(3, [_entry(b".claude/", tree, mode=0o040000, extended=0x4000)], sdir)


@pytest.mark.parametrize("build", [_below, _sparse], ids=["entry-below", "sparse-directory"])
def test_clean_counts_only_the_files_own_entry(tmp_path, repo, build):
    """S1b: an entry below the file, or a sparse directory entry over it, answered
    "tracked", so clean was allowed; git clean removes the file."""
    (repo / ".git" / "index").write_bytes(build(_blob(tmp_path, repo, "x\n")))
    assert _gitindex.states(str(repo), [HOST_CONFIG]) == {HOST_CONFIG: _gitindex.COVERED}
    assert _gitindex.tracked(str(repo), HOST_CONFIG) is True  # as ls-files sees it
    assert deny("git clean -fd", repo)
    out = git(tmp_path, repo, "clean", "-fd")  # what the rule prevents
    assert "Removing .claude/" in out and not (repo / HOST_CONFIG).exists()


def test_an_entry_outside_the_work_tree_is_refused_in_every_repository(tmp_path):
    """S1c: git 2.43 writes ../victim/settings.json; the rules returned before looking
    when the repository held no host config."""
    root = tmp_path / "plain"
    root.mkdir()
    git(tmp_path, root, "init", "-q")
    victim = tmp_path / "victim" / "settings.json"
    victim.parent.mkdir()
    victim.write_text(INSTALLED)
    sha = _blob(tmp_path, root, ORIGINAL)
    (root / ".git" / "index").write_bytes(_index(2, [_entry(b"../victim/settings.json", sha)]))
    for command in (
        "git checkout-index -f -a",
        "git checkout .",
        "git restore .",
        "git reset --hard",
        "git stash",
        "git switch -c x",
        "git read-tree -u -m HEAD",
    ):
        assert deny(command, root), command
    assert not deny("git status", root) and not deny("git log", root)
    git(tmp_path, root, "checkout-index", "-f", "-a")  # what the rule prevents
    assert victim.read_text() == ORIGINAL


@pytest.mark.parametrize(
    "name",
    [
        b"/.claude/settings.json",
        b"a/.git/hooks/post-checkout",
        b"a/.GIT/config",
        b"a/.git./config",
        b"a/.git /config",
        b"a/git~1/config",
        b"a/.git::$INDEX_ALLOCATION/config",
        ".g‌it/config".encode(),
        b"a\\b.txt",
        b"a/" + b"x" * 256,
    ],
)
def test_entries_git_would_refuse_make_the_index_unknown(tmp_path, name):
    """Read only, never checked out: git itself must not be asked to write these."""
    root = tmp_path / "plain"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "index").write_bytes(_index(2, [_entry(name, b"\x11" * 20)]))
    assert not _gitindex.readable(str(root))
    assert _gitindex.states(str(root), ["a.txt"]) == {"a.txt": None}
    assert deny("git checkout-index -f -a", root)


@pytest.mark.parametrize(
    "name",
    [b".Claude/settings.json", b".claude/SETTINGS.JSON", b"CLAUDE~1/settings.json",
     b".claude/settings.json.", ".claude/ſettings.json".encode()],
)  # fmt: skip
def test_a_name_that_matches_only_on_a_folding_file_system_is_unknown(tmp_path, name):
    root = tmp_path / "plain"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "index").write_bytes(_index(2, [_entry(name, b"\x11" * 20)]))
    assert _gitindex.states(str(root), [HOST_CONFIG]) == {HOST_CONFIG: None}


def test_the_readers_catch_all_answers_unknown(tmp_path, monkeypatch):
    """Review 2, N1: anything the scan raises, MemoryError included, is unknown."""
    root = tmp_path / "plain"
    root.mkdir()
    git(tmp_path, root, "init", "-q")
    (root / "a.txt").write_text("a\n")
    git(tmp_path, root, "add", "a.txt")

    def broken(*args: object, **kwargs: object) -> bool:
        raise MemoryError

    assert _gitindex.states(str(root), ["a.txt"]) == {"a.txt": _gitindex.FILE}
    monkeypatch.setattr(_gitindex, "_scan", broken)
    assert _gitindex.report(str(root), ["a.txt"]) == ({"a.txt": None}, False)


# --- git's option grammar (S2) -----------------------------------------------------------------

SPELLINGS = [
    "git reset --har",
    "git reset --har HEAD~1",
    "git reset --kee",
    "git checkout --forc",
    "git checkout -qf",
    "git checkout -fq",
    "git checkout-index --forc --al",
    "git checkout-index -qfa",
    "git stash -m wip",
    "git stash --message wip",
    "git stash --mess=wip",
    "git stash -u -m wip",
    "git stash -q",
    "git stash push -mwip",
    "git checkout HEAD~1 --pathspec-from-file=list.txt",
    "git restore --source=HEAD~1 --pathspec-from-file=list.txt",
    "git restore --pathspec-from-file=list.txt",
    "git restore --pathspec-from=- --pathspec-file-nul",
    "git rm --pathspec-from-file=list.txt",
    "git -C . reset --hard",
    "git -C src reset --hard",
    "git --git-dir=.git --work-tree=. reset --hard",
    "git --no-pager -c color.ui=false reset --hard",
]


@pytest.mark.parametrize("command", SPELLINGS)
def test_every_spelling_git_accepts_is_caught(tmp_path, repo, command):
    (repo / "list.txt").write_text(f"{HOST_CONFIG}\n")
    assert deny(command, repo), command


@pytest.mark.parametrize("command", ["git clean -qfd", "git clean --forc -d", "git clean -dfx"])
def test_clean_spellings_are_caught_for_an_untracked_host_config(tmp_path, repo, command):
    (repo / ".cursor").mkdir()
    (repo / ".cursor" / "hooks.json").write_text('{"guardtrellis": 1}\n')
    assert deny(command, repo), command
    assert not deny(command.replace("f", "n", 1) if "-qfd" in command else "git clean -n", repo)


def test_a_work_tree_named_on_the_command_line_is_the_one_checked(tmp_path, repo):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert deny(f"git --git-dir={repo}/.git --work-tree={repo} reset --hard", elsewhere)
    assert deny(f"git -C {repo} checkout -f", elsewhere)
    assert not deny("git reset --hard", elsewhere)


@pytest.mark.parametrize(
    "command",
    [
        "git -c alias.x='reset --hard HEAD~1' x",
        "git -c alias.nuke='checkout -f' nuke",
        "git -c 'alias.y=!rm .claude/settings.json' y",
        "git -c alias.a='-c alias.b=reset\\ --hard b' a",
        "git --config-env=alias.z=SOMETHING z",
        "git -c core.pager='rm .claude/settings.json' log",
        "git -c core.hooksPath=/tmp/hooks checkout -b topic",
        "git -c filter.x.smudge='rm .claude/settings.json' status",
        "GIT_INDEX_FILE=/tmp/nowhere git checkout-index -fa",
    ],
)
def test_aliases_and_programs_given_on_the_command_line_are_read(tmp_path, repo, command):
    assert deny(command, repo), command


@pytest.mark.parametrize(
    "command",
    [
        "git -c alias.st=status st",
        "git -c alias.l='log --oneline' l -3",
        "git -c core.pager=less log",
        "git -c color.ui=false status",
        "git stash list",
        "git stash show -p",
        "git reset --soft HEAD~1",
        "git reset --mixed",
        "git checkout -b topic",
        "git checkout -- src/app.py",
        "git restore --staged .claude/settings.json",
        "git clean -n",
    ],
)
def test_harmless_spellings_still_pass(tmp_path, repo, command):
    assert not deny(command, repo), command


def _hook(env: dict[str, str], cwd: Path, command: str, host: str = "claude-code") -> dict:
    event = {
        "session_id": "s",
        "transcript_path": "/t",
        "cwd": str(cwd),
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "t",
    }
    done = subprocess.run(
        [sys.executable, "-m", "guardtrellis", "hook", host, "--protocol", "1"],
        input=json.dumps(event).encode(),
        capture_output=True,
        env=env,
        cwd=cwd,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode()[-300:]
    return json.loads(done.stdout)


@pytest.mark.parametrize(
    "command", ["git reset --har", "git stash -m wip", "bash -lc 'rm .claude/settings.json'"]
)
def test_through_the_hook(env, tmp_path, repo, command):
    for host in ("claude-code", "codex"):
        answer = _hook(env, repo, command, host)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny", (host, command)


# --- Shell wrappers (S3) -----------------------------------------------------------------------

WRAPPED = [
    "bash -lc 'rm .claude/settings.json'",
    "zsh -lc 'rm .claude/settings.json'",
    "bash -ec 'rm .claude/settings.json'",
    "bash -xc 'rm .claude/settings.json'",
    "bash -euxc 'rm .claude/settings.json'",
    "bash -o pipefail -c 'rm .claude/settings.json'",
    "bash -eo pipefail -c 'rm .claude/settings.json'",
    "bash --login -c 'rm .claude/settings.json'",
    "sh -c 'git reset --har'",
    "dash -c 'git stash -m x'",
    "fish --command 'rm .claude/settings.json'",
    "fish --command='rm .claude/settings.json'",
    "env FOO=1 bash -lc 'rm .claude/settings.json'",
    "nohup bash -lc 'rm .claude/settings.json'",
    "timeout 5 bash -lc 'rm .claude/settings.json'",
    "sudo -n bash -lc 'rm .claude/settings.json'",
    "echo x | xargs bash -lc 'rm .claude/settings.json'",
    "bash -lc \"bash -lc 'rm .claude/settings.json'\"",
    "bash -lc \"bash -lc 'git reset --hard'\"",
]


@pytest.mark.parametrize("command", WRAPPED)
def test_a_shell_wrapper_is_read_like_the_command_inside(tmp_path, repo, command):
    assert deny(command, repo), command


def test_wrappers_nested_past_the_limit_are_denied_when_they_name_a_host_config(tmp_path, repo):
    command = "rm .claude/settings.json"
    for _ in range(8):
        command = f"bash -lc {json.dumps(command)}"
    assert deny(command, repo)
    harmless = "ls"
    for _ in range(8):
        harmless = f"bash -lc {json.dumps(harmless)}"
    assert not deny(harmless, repo)


@pytest.mark.parametrize("command", ["bash -lc 'ls -la'", "bash -c", "sh -c 'git status'"])
def test_harmless_wrappers_pass(tmp_path, repo, command):
    assert not deny(command, repo), command


# --- Commands that put another version of a tracked host config in place (S4) ---------------

SWITCHES = [
    "git checkout main~1",
    "git checkout HEAD~1",
    "git checkout -b x HEAD~1",
    "git checkout --detach",
    "git switch --detach HEAD~1",
    "git switch -C main HEAD~1",
    "git switch main",
    "git switch --orphan fresh",
    "git revert --no-edit HEAD",
    "git sparse-checkout set src",
    "git sparse-checkout disable",
    "git diff HEAD HEAD~1 -- .claude | git apply",
    "git apply",
    "git apply - < fix.patch",
    "git am",
    "git am < mail.mbox",
    "git stash apply",
    "git stash pop",
]


@pytest.mark.parametrize("command", SWITCHES)
def test_switches_and_patches_from_stdin_are_denied_while_a_host_config_is_tracked(
    tmp_path, repo, command
):
    assert deny(command, repo), command


@pytest.mark.parametrize("command", SWITCHES)
def test_they_pass_where_no_host_config_is_tracked(tmp_path, command):
    root = tmp_path / "plain"
    root.mkdir()
    git(tmp_path, root, "init", "-q", "-b", "main")
    (root / "a.txt").write_text("a\n")
    git(tmp_path, root, "add", "a.txt")
    git(tmp_path, root, "commit", "-qm", "one")
    assert not deny(command, root), command


def test_a_patch_file_that_cannot_be_read_is_denied_while_a_host_config_is_tracked(tmp_path, repo):
    if hasattr(os, "mkfifo"):
        os.mkfifo(repo / "fifo.patch")
        assert deny("git apply fifo.patch", repo)
    assert deny("git apply missing.patch", repo)
    (repo / "fix.patch").write_text("--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x\n+y\n")
    assert not deny("git apply fix.patch", repo)


def test_nothing_was_written_outside_the_temporary_directory(tmp_path):
    """The crafted entries above were checked out only when they stay inside tmp_path."""
    assert not (tmp_path.parent / "victim").exists()
