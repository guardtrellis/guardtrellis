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


@pytest.fixture(autouse=True)
def no_settings_of_the_developer(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GuardTrellis reads the user's own git settings, as git does. A developer's may ignore
    ``.claude/settings.local.json`` everywhere, and then our answer rightly differs."""
    for name, value in _env(tmp_path_factory.mktemp("settings")).items():
        if name == "HOME" or name.startswith(("XDG_", "GIT_CONFIG_")):
            monkeypatch.setenv(name, value)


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
    assert _gitindex.refused(str(repo))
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
        ".g\u200cit/config".encode(),
        b"a/../../outside.txt",
    ],
)
def test_entries_git_would_refuse_deny_in_any_repository(tmp_path, name):
    """Read only, never checked out: git itself must not be asked to write these."""
    root = tmp_path / "plain"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "index").write_bytes(_index(2, [_entry(name, b"\x11" * 20)]))
    assert _gitindex.refused(str(root))
    assert _gitindex.states(str(root), ["a.txt"]) == {"a.txt": None}
    assert _selfprotect._shell("git checkout-index -f -a", str(root), ()) == (
        "self_protection_git_index_refused"
    )


def _plain_repo(tmp_path: Path) -> Path:
    root = tmp_path / "plain"
    root.mkdir()
    git(tmp_path, root, "init", "-q", "-b", "main")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print(1)\n")
    git(tmp_path, root, "add", "-A")
    git(tmp_path, root, "commit", "-qm", "one")
    return root


EVERYDAY_GIT = [
    "git checkout main",
    "git checkout -b topic",
    "git switch main",
    "git stash",
    "git stash pop",
    "git reset --hard",
    "git restore src/app.py",
    "git checkout -- src/app.py",
    "git read-tree -u -m HEAD",
    "git checkout-index -f -a",
]


@pytest.mark.parametrize("command", EVERYDAY_GIT)
@pytest.mark.parametrize("shape", ["split", "backslash", "too-large", "long-component"])
def test_no_denial_without_a_host_config_for_an_index_that_is_only_hard_to_read(
    tmp_path, monkeypatch, shape, command
):
    """Review 3, S2a: a split index, a tracked name with a backslash (valid outside
    Windows), an index over the caps: none of these is a reason to deny git where no host
    config is at stake."""
    root = _plain_repo(tmp_path)
    if shape == "split":
        git(tmp_path, root, "update-index", "--split-index")
        (root / "src" / "app.py").write_text("print(2)\n")
        git(tmp_path, root, "add", "src/app.py")
    elif shape == "backslash":
        if os.name == "nt":
            pytest.skip("a backslash is a separator on Windows")
        (root / "tests\\a.txt").write_text("x\n")
        git(tmp_path, root, "add", "tests\\a.txt")
    elif shape == "too-large":
        monkeypatch.setattr(_gitindex, "MAX_INDEX_BYTES", 64)
    else:
        (root / ("d" * 250)).mkdir()
        (root / ("d" * 250) / ("f" * 250)).write_text("x\n")
        git(tmp_path, root, "add", "-A")
    answer = _gitindex.report(str(root), ["src/app.py"])
    assert answer.problem != "refused"
    assert not deny(command, root), (shape, command)


def test_a_split_index_beside_a_host_config_is_merged_and_judged_by_content(tmp_path, repo):
    """Review 4, N3: discards are judged as in an index that is not split."""
    git(tmp_path, repo, "commit", "-qam", "install")
    git(tmp_path, repo, "update-index", "--split-index")
    answer = _gitindex.report(str(repo), [HOST_CONFIG])
    assert answer.problem is None and answer.states == {HOST_CONFIG: _gitindex.FILE}
    assert not deny("git reset --hard", repo)
    assert not deny("git checkout -- .claude", repo)  # from the index: nothing changes
    assert not deny("git stash", repo)
    (repo / HOST_CONFIG).write_text(INSTALLED + " ")  # an edit not yet in the index
    assert deny("git checkout -- .claude", repo)
    assert deny("git reset --hard", repo)


def test_a_refused_entry_in_the_shared_index_of_a_split_index_is_read(tmp_path):
    root = _plain_repo(tmp_path)
    git(tmp_path, root, "update-index", "--split-index")
    shared = next((root / ".git").glob("sharedindex.*"))
    sha = _blob(tmp_path, root, "x\n")
    data = _index(2, [_entry(b"../outside.txt", sha)])
    shared.write_bytes(data)
    assert _gitindex.refused(str(root))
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
    answer = _gitindex.report(str(root), ["a.txt"])
    assert answer.states == {"a.txt": None} and answer.problem == "unreadable"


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
        "git restore --staged src/app.py",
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


@pytest.mark.parametrize(
    "command",
    [
        "nice -n 5 git reset --hard",
        "nice --adjustment=5 git reset --hard",
        "sudo -u root git reset --hard",
        "sudo -n -u root -- git reset --hard",
        "doas -u root git reset --hard",
        "xargs -a /dev/null git reset --hard",
        "timeout -s KILL 5 git reset --hard",
        "timeout -k 1 5 git reset --hard",
        "env -u HOME git reset --hard",
        "env -C . git reset --hard",
        "ionice -c 3 git reset --hard",
        "stdbuf -o 0 git reset --hard",
        "tcsh -c 'git reset --hard'",
        "csh -c 'git reset --hard'",
        "mksh -c 'git reset --hard'",
    ],
)
def test_wrapper_options_with_values_are_skipped(tmp_path, repo, command):
    """Review 3, item 4: the value of a wrapper's option was read as the command."""
    assert deny(command, repo), command
    assert not deny(command.replace("--hard", "--soft"), repo), command


def test_env_chdir_moves_the_command(tmp_path, repo):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (repo / HOST_CONFIG).write_text(INSTALLED + " ")
    # Paths as a POSIX shell takes them (Git Bash on Windows): a backslash there escapes.
    assert deny(f"env -C {repo.as_posix()} git reset --hard", elsewhere)
    assert not deny(f"env -C {elsewhere.as_posix()} git reset --hard", repo)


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


# --- Commands that move HEAD or apply commits: the documented gap (review 3) ---------------
# The integrator's rule: precision first. Branch and commit switches, merge, pull, rebase,
# cherry-pick, revert, sparse-checkout and stash apply can put another version of a
# committed host config in place; they are allowed, and doctor detects the change.

SWITCHES = [
    "git checkout main~1",
    "git checkout HEAD~1",
    "git checkout -b x HEAD~1",
    "git checkout --detach",
    "git switch --detach HEAD~1",
    "git switch -C main HEAD~1",
    "git switch main",
    "git switch -",
    "git revert --no-edit HEAD",
    "git merge --ff-only HEAD~1",
    "git rebase --onto HEAD~1 main",
    "git cherry-pick HEAD~1",
    "git pull --ff-only . main",
    "git sparse-checkout set src",
    "git stash apply",
    "git stash pop",
]


@pytest.mark.parametrize("command", SWITCHES)
def test_switches_and_commits_are_the_documented_gap(tmp_path, repo, command):
    git(tmp_path, repo, "commit", "-qam", "installed")  # the host config committed, clean
    assert not deny(command, repo), command


@pytest.mark.parametrize("command", SWITCHES)
def test_they_pass_where_no_host_config_is_tracked(tmp_path, command):
    root = tmp_path / "plain"
    root.mkdir()
    git(tmp_path, root, "init", "-q", "-b", "main")
    (root / "a.txt").write_text("a\n")
    git(tmp_path, root, "add", "a.txt")
    git(tmp_path, root, "commit", "-qm", "one")
    assert not deny(command, root), command


# --- Patches (review 3, S1f) ---------------------------------------------------------------

PATCH_TO_CONFIG = "--- a/.claude/settings.json\n+++ b/.claude/settings.json\n@@ -1 +1 @@\n-x\n+y\n"
PATCH_TO_APP = "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x\n+y\n"


@pytest.mark.parametrize(
    "command,patch",
    [
        ("git apply fix.patch", PATCH_TO_CONFIG),
        ("git apply --cached fix.patch", PATCH_TO_CONFIG),  # review 4, S3
        ("git apply --index fix.patch", PATCH_TO_CONFIG),
        ("git apply --directory=.claude fix.patch", PATCH_TO_CONFIG.replace(".claude/", "")),
        ("git apply --directory .claude fix.patch", PATCH_TO_CONFIG.replace(".claude/", "")),
        ("git apply -p0 fix.patch", PATCH_TO_CONFIG.replace("a/", "").replace("b/", "")),
        (
            "git apply fix.patch",
            '--- "a/.claude/settings.json"\n+++ "b/.claude/settings.json"\n@@ -1 +1 @@\n-x\n+y\n',
        ),
        ("git apply fix.patch", 'diff --git "a/.claude/settings.json" "b/.claude/settings.json"\n'),
        ("git apply < fix.patch", PATCH_TO_CONFIG),
        ("git apply - < fix.patch", PATCH_TO_CONFIG),
        ("cat fix.patch | git apply", PATCH_TO_CONFIG),
        ("git am fix.patch", PATCH_TO_CONFIG),
        ("git am < fix.patch", PATCH_TO_CONFIG),
        ("git apply <<'EOF'\n" + PATCH_TO_CONFIG + "EOF", ""),
        ("git apply <<< '" + PATCH_TO_CONFIG + "'", ""),
        ("git diff HEAD HEAD~1 -- .claude | git apply", ""),
    ],
)
def test_a_patch_that_names_a_host_config_is_denied(tmp_path, repo, command, patch):
    (repo / "fix.patch").write_text(patch)
    assert deny(command, repo), command
    (repo / "fix.patch").write_text(PATCH_TO_APP)
    if "EOF" not in command and "<<<" not in command and "git diff" not in command:
        assert not deny(command, repo), command


def _windows_paths(monkeypatch: pytest.MonkeyPatch, module: object) -> None:
    """``module`` sees Windows' os.path (ntpath) and separator, as on Windows."""
    import ntpath
    import types

    shim = types.ModuleType("os")
    shim.__dict__.update(os.__dict__)
    shim.path = ntpath
    shim.sep = "\\"
    monkeypatch.setattr(module, "os", shim)


@pytest.mark.parametrize(
    ("spec", "hit"),
    [
        (".claude", True),
        (".claude/settings.json", True),
        ("./.claude/", True),
        (".claude\\settings.json", True),
        (".", True),
        ("*.json", True),
        (":/", True),
        ("src", False),
        (".claude/settings.local.json", False),
    ],
)
def test_a_pathspec_covers_a_host_config_with_windows_separators(monkeypatch, spec, hit):
    """On Windows the /-separated name of a host config was joined to the root unnormalised
    (``C:\\r\\.claude/settings.json``) and compared with the normalised pathspec: no
    pathspec but ``.`` covered it, so ``git checkout -- .claude`` was allowed."""
    from guardtrellis.hooks import _shell

    _windows_paths(monkeypatch, _shell)
    assert _shell._pathspec_hits(spec, HOST_CONFIG, "C:\\r", "C:\\r") is hit
    assert _shell._pathspec_hits("settings.json", HOST_CONFIG, "C:\\r", "C:\\r\\.claude") is True


@pytest.mark.parametrize(
    "command",
    [
        "git apply <<'EOF'\n" + PATCH_TO_APP + "EOF",
        "git diff HEAD HEAD~1 -- src | git apply",
        "git apply",
    ],
)
def test_patches_that_name_no_host_config_pass(tmp_path, repo, command):
    (repo / "fix.patch").write_text(PATCH_TO_CONFIG)
    assert not deny(command, repo), command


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


def test_a_sha256_repository_compares_with_sha256_blob_names(tmp_path):
    root = tmp_path / "sha256"
    root.mkdir()
    git(tmp_path, root, "init", "-q", "--object-format=sha256")
    (root / ".claude").mkdir()
    (root / HOST_CONFIG).write_text(INSTALLED)
    git(tmp_path, root, "add", "-A")
    answer = _gitindex.report(str(root), [HOST_CONFIG])
    assert answer.hash_size == 32 and answer.states == {HOST_CONFIG: _gitindex.FILE}
    assert _gitindex.worktree_differs(str(root), HOST_CONFIG, answer) is False
    assert not deny("git reset --hard", root)
    (root / HOST_CONFIG).write_text(INSTALLED + " ")  # an edit not yet in the index
    assert _gitindex.worktree_differs(str(root), HOST_CONFIG, answer) is True
    assert deny("git reset --hard", root)


# --- Review 4, S1: the refused-entry scan reads the index as git does --------------------------


def _loose_entry(
    path: bytes,
    sha: bytes,
    *,
    pad: bytes | None = None,
    extended: int | None = None,
    name_length: int | None = None,
) -> bytes:
    """An entry as git would still read it: ``pad`` replaces the NUL padding (git ignores
    what it holds), and ``name_length`` the length field (0xFFF: up to the NUL)."""
    length = min(len(path), 0xFFF) if name_length is None else name_length
    flags = length | (0x4000 if extended is not None else 0)
    head = b"\0" * 24 + struct.pack(">I", 0o100644) + b"\0" * 12 + sha + struct.pack(">H", flags)
    if extended is not None:
        head += struct.pack(">H", extended)
    body = head + path
    size = (len(head) + len(path) + 8) & ~7
    padding = b"\0" * (size - len(body)) if pad is None else pad[: size - len(body)]
    return body + padding.ljust(size - len(body), b"\0")


def _escaping_repo(tmp_path: Path, before: list[bytes], version: int = 2) -> tuple[Path, Path]:
    """A repository with no host config whose index holds ``before`` and then an entry
    escaping the work tree, to a sibling inside tmp_path."""
    root = tmp_path / "plain"
    root.mkdir()
    git(tmp_path, root, "init", "-q")
    victim = tmp_path / "victim" / "settings.json"
    victim.parent.mkdir()
    victim.write_text(INSTALLED)
    sha = _blob(tmp_path, root, ORIGINAL)
    escaping = _loose_entry(b"../victim/settings.json", sha)
    entries = [entry.replace(b"\x11" * 20, sha) for entry in before] + [escaping]
    (root / ".git" / "index").write_bytes(_index(version, entries))
    return root, victim


TRIGGERS = {
    "non-zero padding": [_loose_entry(b"a.txt", b"\x11" * 20, pad=b"\x01\x02\x03\x04\x05\x06\x07")],
    "no NUL after the name": [_loose_entry(b"b.txt", b"\x11" * 20, pad=b"zzzzzzzz")],
    "a path over 4,096 bytes": [
        _loose_entry(b"!" + b"a" * 4200, b"\x11" * 20, extended=0x4000, name_length=0xFFF)
    ],
}


@pytest.mark.parametrize("trigger", sorted(TRIGGERS))
def test_an_escaping_entry_after_what_git_tolerates_is_still_refused(tmp_path, trigger):
    """Review 4, S1: the scan stopped at the first anomaly git reads past, and in a repo
    with no host config the command was allowed; git then wrote outside the work tree."""
    root, victim = _escaping_repo(tmp_path, TRIGGERS[trigger], version=3)
    assert _gitindex.refused(str(root)), trigger
    assert _selfprotect._shell("git checkout-index -f -a", str(root), ()) == (
        "self_protection_git_index_refused"
    )
    assert deny("git checkout .", root)
    git(tmp_path, root, "checkout-index", "-f", "-a")  # what the rule prevents
    assert victim.read_text() == ORIGINAL


def test_an_index_over_the_answer_cap_is_still_read_for_refused_entries(tmp_path, monkeypatch):
    """The review's 72 MB index (560k skip-worktree entries, then the escaping one), with the
    cap brought down to its size: the answers are unknown, the refusal is not."""
    filler = [
        _loose_entry(f"pad/{n:04d}".encode(), b"\x11" * 20, extended=0x4000) for n in range(200)
    ]
    root, _ = _escaping_repo(tmp_path, filler, version=3)
    monkeypatch.setattr(_gitindex, "MAX_INDEX_BYTES", 1024)
    assert _gitindex.report(str(root), ["pad/0001"]).problem == "refused"
    assert deny("git checkout-index -f -a", root)


def test_past_the_backstop_the_index_is_unknown_and_nothing_is_denied(tmp_path, monkeypatch):
    root, _ = _escaping_repo(tmp_path, [])
    monkeypatch.setattr(_gitindex, "_BACKSTOP_BYTES", 64)
    assert _gitindex.report(str(root), ["a.txt"]).problem == "too_large"
    assert not deny("git checkout-index -f -a", root)


def test_a_truncated_index_git_cannot_read_is_not_refused(tmp_path):
    root, _ = _escaping_repo(tmp_path, [])
    index = root / ".git" / "index"
    index.write_bytes(index.read_bytes()[:-40])  # cut into the escaping entry
    assert not _gitindex.refused(str(root))


# --- Review 4, S1, continued: every reading git's create_from_disk does ------------------------

ESCAPE = b"../victim/settings.json"


def _head(sha: bytes, length: int, extended: int | None = None) -> bytes:
    flags = length | (0x4000 if extended is not None else 0)
    head = b"\0" * 24 + struct.pack(">I", 0o100644) + b"\0" * 12 + sha + struct.pack(">H", flags)
    return head + (b"" if extended is None else struct.pack(">H", extended))


def _v2(sha: bytes, name: bytes, length: int | None = None, extended: int | None = None) -> bytes:
    """A v2/v3 entry whose bytes after the head are ``name``, padded with NULs as git pads
    an entry of ``length`` (default: the name's)."""
    head = _head(sha, len(name) if length is None else length, extended)
    size = (len(head) + (len(name) if length is None else length) + 8) & ~7
    return (head + name).ljust(size, b"\0")


def _git_bytes(tmp_path: Path, repo: Path, *args: str) -> bytes:
    done = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        env=_env(tmp_path),
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def _offset_table(sha: bytes) -> bytes:
    """One entry, a.txt; then an uppercase extension git ignores, holding an escaping entry,
    and an offset table (IEOT, validated by EOIE) whose one block starts there. git with
    index.threads reads its entries from the table's blocks."""
    entry = _v2(sha, b"a.txt")
    end = 12 + len(entry)
    hidden = _v2(sha, ESCAPE)
    ignored = b"ZZZZ" + struct.pack(">I", len(hidden))
    table = struct.pack(">III", 1, end + len(ignored), 1)
    ieot = b"IEOT" + struct.pack(">I", len(table))
    eoie = b"EOIE" + struct.pack(">II", 24, end) + hashlib.sha1(ignored + ieot).digest()
    body = b"DIRC" + struct.pack(">II", 2, 1) + entry + ignored + hidden + ieot + table + eoie
    return body + hashlib.sha1(body).digest()


GIT_READS = {
    # An extended entry in a v2 index: git reads the extended flags in any version.
    "v2 extended flags": lambda sha: _index(
        2, [_v2(sha, b"a.txt", extended=0x4000), _v2(sha, ESCAPE)]
    ),
    # git ignores the first v4 entry's strip count: there is no previous name.
    "v4 first strip count": lambda sha: _index(
        4, [_head(sha, 0xFFF) + b"\x05" + ESCAPE + b"\0"]
    ),
    # An overflowing varint is 0 and consumes nothing: its bytes start the name.
    "v4 varint overflow": lambda sha: _index(
        4, [_head(sha, 0xFFF) + b"\xff" * 10 + b"/../" + ESCAPE + b"\0"]
    ),
    # v4: the length field, not the NUL, decides where the next entry starts.
    "v4 length past the NUL": lambda sha: _index(
        4, [_head(sha, 7) + b"\0" + b"a.txt\0\0\0", _head(sha, 0xFFF) + b"\x07" + ESCAPE + b"\0"]
    ),
    "offset table": _offset_table,
}  # fmt: skip


@pytest.mark.parametrize("layout", sorted(GIT_READS))
def test_an_escaping_entry_git_reads_its_own_way_is_refused(tmp_path, layout):
    root, victim = _escaping_repo(tmp_path, [])
    sha = _blob(tmp_path, root, ORIGINAL)
    (root / ".git" / "index").write_bytes(GIT_READS[layout](sha))
    assert _gitindex.refused(str(root)), layout
    assert deny("git checkout-index -f -a", root)
    threads = ["-c", "index.threads=4"] if layout == "offset table" else []
    if layout == "v4 varint overflow":
        # git takes the name below (its checkout then fails on the first, missing,
        # directory); the judged name is git's.
        listed = _git_bytes(tmp_path, root, "ls-files", "-z").split(b"\0")[0]
        assert listed == b"\xff" * 10 + b"/../" + ESCAPE
        return
    git(tmp_path, root, *threads, "checkout-index", "-f", "-a")  # what the rule prevents
    assert victim.read_text() == ORIGINAL


@pytest.mark.parametrize(
    ("disk", "length", "git_path"),
    [
        (b"a/.gi" + b"t", 5, "a/.git"),  # git copies one byte past the length
        (b"..\0zz", 5, ".."),  # and the name ends at its first NUL
    ],
)
def test_the_path_judged_is_the_one_git_takes(tmp_path, disk, length, git_path):
    root = _plain_repo(tmp_path)
    sha = _blob(tmp_path, root, ORIGINAL)
    (root / ".git" / "index").write_bytes(_index(2, [_v2(sha, disk, length)]))
    listed = git(tmp_path, root, "ls-files", "-z").split("\0")[0]
    # With no NUL after the copied byte git reads on into whatever memory follows: zeros on
    # Linux and macOS, other bytes with Git for Windows (CI listed "a/.gite"). The entry is
    # refused either way.
    assert listed == git_path or (sys.platform == "win32" and listed.startswith(git_path))
    assert _gitindex.refused(str(root))


def test_an_index_git_gives_up_on_is_not_refused(tmp_path):
    """An extended flag git does not know: it reads nothing, and writes nothing."""
    root, victim = _escaping_repo(tmp_path, [])
    sha = _blob(tmp_path, root, ORIGINAL)
    index = _index(3, [_v2(sha, b"a.txt", extended=0x0001), _v2(sha, ESCAPE)])
    (root / ".git" / "index").write_bytes(index)
    assert not _gitindex.refused(str(root))
    assert not deny("git checkout-index -f -a", root)
    done = subprocess.run(
        ["git", "-C", str(root), "checkout-index", "-f", "-a"],
        capture_output=True,
        env=_env(tmp_path),
        timeout=60,
        check=False,
    )
    assert done.returncode != 0
    assert victim.read_text() == INSTALLED


def test_overlapping_offset_table_blocks_are_refused(tmp_path, monkeypatch):
    """Blocks that would have git read more than the whole file: only a crafted table
    overlaps, and what git then reads is not bounded."""
    root, _ = _escaping_repo(tmp_path, [])
    sha = _blob(tmp_path, root, ORIGINAL)
    entry = _v2(sha, b"a.txt")
    table = struct.pack(">I", 1) + struct.pack(">II", 12, 1) * 40
    ieot = b"IEOT" + struct.pack(">I", len(table))
    eoie = b"EOIE" + struct.pack(">II", 24, 12 + len(entry)) + hashlib.sha1(ieot).digest()
    body = b"DIRC" + struct.pack(">II", 2, 1) + entry + ieot + table + eoie
    (root / ".git" / "index").write_bytes(body + hashlib.sha1(body).digest())
    assert _gitindex.refused(str(root))


@pytest.mark.parametrize(
    "command",
    [
        "env -S 'git reset --hard'",
        "env --split-string='git reset --hard'",
        "env --split-string 'git reset --hard'",
        "env -S'git reset --hard'",
        "env -i -S 'git reset --hard'",
        "env -S 'rm .claude/settings.json'",
        "env -S 'bash -lc \"git reset --hard\"'",
    ],
)
def test_env_split_string_is_read_as_the_command(tmp_path, repo, command):
    """Review 4, S2: env -S's value was skipped as an option value; it is the command."""
    assert deny(command, repo), command
    assert not deny(command.replace("--hard", "--soft").replace("rm ", "ls "), repo), command


# --- Review 4, S4a: a CRLF work tree over an LF blob is unchanged --------------------------


@pytest.mark.parametrize("setup", ["autocrlf", "gitattributes"])
def test_a_crlf_checkout_of_an_unchanged_host_config_is_not_a_change(tmp_path, setup):
    root = tmp_path / "crlf"
    root.mkdir()
    git(tmp_path, root, "init", "-q", "-b", "main")
    if setup == "autocrlf":
        git(tmp_path, root, "config", "core.autocrlf", "true")
    else:
        (root / ".gitattributes").write_text("*.json text eol=crlf\n")
    (root / ".claude").mkdir()
    (root / HOST_CONFIG).write_text(INSTALLED.replace("\n", "\r\n"), newline="")
    git(tmp_path, root, "add", "-A")
    git(tmp_path, root, "commit", "-qm", "one")
    assert b"\r\n" in (root / HOST_CONFIG).read_bytes()
    assert git(tmp_path, root, "status", "--porcelain") == ""  # git sees no change
    for command in ("git reset --hard", "git stash", "git checkout -f", "git restore ."):
        assert not deny(command, root), (setup, command)
    (root / HOST_CONFIG).write_text(INSTALLED.replace("\n", " \r\n"), newline="")
    assert deny("git reset --hard", root)


# --- Review 4, S4b: clean and stash -u remove what git would remove ------------------------


@pytest.fixture
def local(tmp_path: Path) -> Path:
    """A committed project with an untracked .claude/settings.local.json holding
    GuardTrellis's entries, and a junk file."""
    root = tmp_path / "local"
    root.mkdir()
    git(tmp_path, root, "init", "-q", "-b", "main")
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text(ORIGINAL)
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print(1)\n")
    git(tmp_path, root, "add", "-A")
    git(tmp_path, root, "commit", "-qm", "one")
    (root / ".claude" / "settings.local.json").write_text(INSTALLED)
    (root / "junk.tmp").write_text("x\n")
    return root


def _git_would_remove(tmp_path: Path, root: Path, *flags: str) -> bool:
    out = git(tmp_path, root, "clean", "-n", *flags)
    return ".claude/settings.local.json" in out or "Would remove .claude/\n" in out


IGNORE_SETUPS = {
    "not ignored": {},
    ".gitignore": {".gitignore": ".claude/settings.local.json\n"},
    "nested .gitignore": {".claude/.gitignore": "settings.local.json\n"},
    "glob": {".gitignore": "*.local.json\n"},
    "double star": {".gitignore": "**/settings.local.json\n"},
    "anchored": {".gitignore": "/.claude/settings.local.json\n"},
    "directory": {".gitignore": ".claude/\n"},
    "negated back": {".gitignore": "*.json\n!.claude/settings.local.json\n"},
    "info/exclude": {".git/info/exclude": "settings.local.json\n"},
    "class": {".gitignore": ".claude/settings.[lL]ocal.json\n"},
}


@pytest.mark.parametrize("setup", sorted(IGNORE_SETUPS))
@pytest.mark.parametrize("flags", [("-f",), ("-fd",), ("-fdx",), ("-fdX",), ("-fx",)])
def test_clean_is_denied_exactly_when_git_would_remove_the_host_config(
    tmp_path, local, setup, flags
):
    for name, text in IGNORE_SETUPS[setup].items():
        (local / name).parent.mkdir(parents=True, exist_ok=True)
        (local / name).write_text(text)
    if setup == "directory":
        git(tmp_path, local, "rm", "-q", "--cached", ".claude/settings.json")
    removes = _git_would_remove(tmp_path, local, *[f.replace("f", "") for f in flags if f != "-f"])
    assert deny(f"git clean {' '.join(flags)}", local) is removes, (setup, flags, removes)


@pytest.mark.parametrize("setup", sorted(IGNORE_SETUPS))
def test_the_ignore_matcher_agrees_with_git_check_ignore(tmp_path, local, setup):
    from guardtrellis.hooks import _gitignore

    for name, text in IGNORE_SETUPS[setup].items():
        (local / name).parent.mkdir(parents=True, exist_ok=True)
        (local / name).write_text(text)
    done = subprocess.run(
        ["git", "-C", str(local), "check-ignore", "-q", ".claude/settings.local.json"],
        env=_env(tmp_path),
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert _gitignore.ignored(str(local), ".claude/settings.local.json") is (done.returncode == 0)


def test_core_excludes_file_is_read(tmp_path, local, monkeypatch):
    from guardtrellis.hooks import _gitignore

    excludes = tmp_path / "excludes"
    excludes.write_text("settings.local.json\n")
    git(tmp_path, local, "config", "core.excludesFile", str(excludes))
    assert _gitignore.ignored(str(local), ".claude/settings.local.json") is True
    assert not deny("git clean -fd", local)
    assert deny("git clean -fdx", local)


@pytest.mark.parametrize(
    "command,ignored,denied",
    [
        ("git stash -u", False, True),
        ("git stash -u", True, False),
        ("git stash --include-untracked", True, False),
        ("git stash -a", True, True),
        ("git stash --all", False, True),
        ("git stash", False, False),
    ],
)
def test_stash_u_removes_only_what_git_would(tmp_path, local, command, ignored, denied):
    if ignored:
        (local / ".gitignore").write_text(".claude/settings.local.json\n")
        git(tmp_path, local, "add", ".gitignore")
        git(tmp_path, local, "commit", "-qm", "ignore")
    assert deny(command, local) is denied, command


def test_an_unreadable_rules_file_means_allow(tmp_path, local, monkeypatch):
    from guardtrellis.hooks import _gitignore, _gitindex

    (local / ".gitignore").write_text("*.local.json\n")
    original = _gitindex._read
    monkeypatch.setattr(
        _gitindex, "_read", lambda p, n: None if p.endswith(".gitignore") else original(p, n)
    )
    assert _gitignore.ignored(str(local), ".claude/settings.local.json") is None
    assert not deny("git clean -fd", local)


def test_a_quoted_patch_name_with_a_non_octal_escape_is_read(tmp_path, repo):
    """Review 4, N1: \\999 passed isdigit() and int(..., 8) raised."""
    from guardtrellis.hooks import _shell

    assert _shell._unquote('"a/x\\999"') == "a/x\\999"
    assert _shell._unquote('"a/\\303\\251"') == "a/é"
    (repo / "fix.patch").write_text('--- "a/x\\999"\n+++ "b/x\\999"\n@@ -1 +1 @@\n-x\n+y\n')
    assert not deny("git apply fix.patch", repo)


def test_a_reftable_repository_with_no_index_is_unknown(tmp_path):
    """Review 4, N4: under reftable HEAD names refs/heads/.invalid."""
    root = tmp_path / "reftable"
    (root / ".git" / "reftable").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/.invalid\n")
    (root / ".git" / "config").write_text("[extensions]\n\trefStorage = reftable\n")
    assert _gitindex.report(str(root), [HOST_CONFIG]).problem == "missing"
