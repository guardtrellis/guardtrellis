"""Self-protection for git commands across the states a host config can be in, against real
repositories built once with git (``tmp_path`` only, system and global config ignored):

- installed: tracked, and the work tree differs from its index entry (GuardTrellis's
  install changed it);
- clean: tracked and unchanged;
- untracked: not in the index, in an untracked directory;
- ignored: untracked and ignored by .gitignore;
- two: as untracked, plus a marked .cursorignore untracked at the root.

Each cell is what docs say the rule does: commands that would rewrite or remove the host
config are denied (or report the index unknown); reads, and commands that leave it alone in
that state, are allowed."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from guardtrellis.hooks import _selfprotect, _shell

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

ORIGINAL = '{"hooks": {}}\n'
INSTALLED = '{"hooks": {"PreToolUse": "guardtrellis hook claude-code"}}\n'
HOST_CONFIG = ".claude/settings.json"
STATES = ("installed", "clean", "untracked", "ignored", "two")


def _git(base: Path, repo: Path, *args: str) -> None:
    home = base / "home"
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(home / "gitconfig"),
        "GIT_CEILING_DIRECTORIES": str(base),
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    done = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, (args, done.stderr)


def _build(base: Path, state: str) -> Path:
    root = base / state
    (root / "src").mkdir(parents=True)
    (root / ".claude").mkdir()
    (root / "src" / "app.py").write_text("print(1)\n")
    _git(base, root, "init", "-q", "-b", "main")
    if state in ("installed", "clean"):
        (root / HOST_CONFIG).write_text(ORIGINAL if state == "installed" else INSTALLED)
    if state == "ignored":
        (root / ".gitignore").write_text(HOST_CONFIG + "\n")
    _git(base, root, "add", "-A")
    _git(base, root, "commit", "-qm", "one")
    (root / HOST_CONFIG).write_text(INSTALLED)
    if state == "two":
        (root / ".cursorignore").write_text("# guardtrellis\n.env\n")
    for name, path in PATCHES.items():
        (root / name).write_text(_patch(path))
    return root


def _patch(path: str) -> str:
    return f"--- {path}\n+++ {path}\n@@ -1 +1 @@\n-old\n+new\n"


# Patches the rules read (untracked files beside the repository's own).
PATCHES = {
    "host.patch": "a/.claude/settings.json",
    "host0.patch": ".claude/settings.json",
    "name.patch": "settings.json",
    "src.patch": "a/src/app.py",
    "deep.patch": "x/y/.cursorignore",
}


@pytest.fixture(scope="module")
def repos(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    base = tmp_path_factory.mktemp("git-states")
    return {state: _build(base, state) for state in STATES}


CACHEINFO = (
    "git update-index --cacheinfo "
    "100644,e69de29bb2d1d6434b8b29ae775ad8c2e48c5391,.claude/settings.json"
)
D, R = "self_protection_host_config", None
#         installed clean untracked ignored two
MATRIX: dict[str, tuple[str | None, ...]] = {
    "git status": (R, R, R, R, R),
    "git checkout .": (D, R, R, R, R),
    "git checkout -- .claude/settings.json": (D, R, R, R, R),
    "git checkout main -- .claude/settings.json": (D, D, D, D, D),  # from a commit
    "git checkout HEAD .claude/settings.json": (D, D, D, D, D),
    "git checkout .claude/settings.json": (D, R, R, R, R),
    "git checkout '*.json'": (D, R, R, R, R),
    "git checkout :/": (D, R, R, R, R),
    "git checkout -f": (D, R, R, R, R),
    "git checkout -f main": (D, R, R, R, R),
    "git checkout main": (R, R, R, R, R),  # a branch switch: the documented gap
    "git checkout -- src": (R, R, R, R, R),
    "git checkout -f -- src": (R, R, R, R, R),
    "git checkout main -- src": (R, R, R, R, R),
    "git checkout --pathspec-from-file=list": (D, D, D, D, D),
    "git switch -f main": (D, R, R, R, R),
    "git switch main": (R, R, R, R, R),
    "git restore .": (D, R, R, R, R),
    "git restore --staged .claude/settings.json": (D, D, D, D, D),
    "git restore --source=HEAD .claude/settings.json": (D, D, D, D, D),
    "git restore src": (R, R, R, R, R),
    "git restore --pathspec-from-file=list": (D, D, D, D, D),
    "git reset --hard": (D, R, R, R, R),
    "git reset --merge": (D, R, R, R, R),
    "git reset --keep": (D, R, R, R, R),
    "git reset .claude/settings.json": (D, D, D, D, D),
    "git reset src": (R, R, R, R, R),
    "git reset --pathspec-from-file=list": (D, D, D, D, D),
    "git stash": (D, R, R, R, R),
    "git stash push": (D, R, R, R, R),
    "git stash push -- src": (R, R, R, R, R),
    "git stash push -- .claude": (D, R, R, R, R),
    "git stash -u": (D, R, D, R, D),  # untracked files go too, not ignored ones
    "git stash push -u": (D, R, D, R, D),
    "git stash save -u": (D, R, D, R, D),
    "git stash --include-untracked": (D, R, D, R, D),
    "git stash -a": (D, R, D, D, D),  # ignored ones too
    "git stash --all": (D, R, D, D, D),
    "git stash push --al": (D, R, D, D, D),
    "git stash push -m msg": (D, R, R, R, R),
    "git stash push -mu": (D, R, R, R, R),  # "u" is the message, not --include-untracked
    "git stash push -m -u": (D, R, R, R, R),
    "git stash push -m .claude/settings.json -- src": (R, R, R, R, R),
    "git stash pop": (R, R, R, R, R),  # putting a stash back: the documented gap
    "git stash list": (R, R, R, R, R),
    "git read-tree -u -m HEAD": (D, R, R, R, R),
    "git read-tree HEAD": (D, D, R, R, R),  # replaces the index entry of a tracked file
    "git read-tree -n HEAD": (R, R, R, R, R),
    "git read-tree --dry-run HEAD": (R, R, R, R, R),
    "git checkout-index -a": (R, R, R, R, R),  # never overwrites without -f
    "git checkout-index -f -a": (D, R, R, R, R),
    "git checkout-index -f .claude/settings.json": (D, D, D, D, D),
    "git checkout-index -f src/app.py": (R, R, R, R, R),
    "git checkout-index -f --stdin": (D, D, D, D, D),
    "git update-index --index-info": (D, D, D, D, D),
    CACHEINFO: (D, D, D, D, D),
    "git update-index --refresh": (R, R, R, R, R),
    "git clean -n": (R, R, R, R, R),
    "git clean -f": (R, R, R, R, D),  # without -d, an untracked directory stays
    "git clean -fd": (R, R, D, R, D),
    "git clean -fx": (R, R, R, R, D),
    "git clean -fdx": (R, R, D, D, D),
    "git clean -fdX": (R, R, R, D, R),  # only ignored files
    "git clean -f -- src": (R, R, R, R, R),
    "git clean -f .claude": (R, R, D, R, D),  # a pathspec descends
    "git rm .claude/settings.json": (D, D, D, D, D),
    "git rm src/app.py": (R, R, R, R, R),
    "git mv .claude/settings.json x.json": (D, D, D, D, D),
    "git rm --pathspec-from-file=list": (D, D, D, D, D),
    "git merge x": (R, R, R, R, R),  # the documented gap
    "git apply host.patch": (D, D, D, D, D),
    "git apply < host.patch": (D, D, D, D, D),
    "cat host.patch | git apply": (D, D, D, D, D),
    "git apply -p0 < host0.patch": (D, D, D, D, D),
    "git apply -p0 host0.patch": (D, D, D, D, D),
    "git apply host0.patch": (D, D, D, D, D),  # the name as written counts too
    "git apply -p0 --directory=.claude name.patch": (D, D, D, D, D),
    "git apply src.patch": (R, R, R, R, R),
    "git apply -p2 < deep.patch": (D, D, D, D, D),  # a host-config name at any depth
    "git apply -p2 deep.patch": (D, D, D, D, D),
    "git apply --cached host.patch": (D, D, D, D, D),
    "git am host.patch": (D, D, D, D, D),
    "git am --continue < host.patch": (R, R, R, R, R),  # continues; reads no patch
    "git am --quit < host.patch": (R, R, R, R, R),
    "git am --abort": (R, R, R, R, R),
    "git apply <<< '--- a/src/app.py'": (R, R, R, R, R),  # a here-string is the patch
    "git apply <<< '--- a/.claude/settings.json'": (D, D, D, D, D),
    "git apply <<EOF\n--- a/.claude/settings.json\nEOF": (D, D, D, D, D),
}


@pytest.mark.parametrize("command", list(MATRIX))
def test_each_git_command_in_each_state(isolate, repos, command):
    got = tuple(_selfprotect._shell(command, str(repos[state]), ()) for state in STATES)
    assert got == MATRIX[command]


# --- Host configs GuardTrellis wrote in a repository ------------------------------------------


def test_a_repository_host_config_is_ours_only_when_its_first_mib_names_guardtrellis(tmp_path):
    root = tmp_path / "repo"
    (root / ".claude").mkdir(parents=True)
    (root / ".cursor").mkdir()
    (root / ".github" / "hooks").mkdir(parents=True)
    (root / ".claude" / "settings.json").write_text('{"hooks": "GuardTrellis hook"}')
    (root / ".claude" / "settings.local.json").write_bytes(b" " * (1 << 20) + b"guardtrellis")
    (root / ".cursor" / "hooks.json").write_text("{}")
    (root / ".github" / "hooks" / "b.json").write_text("guardtrellis")
    (root / ".github" / "hooks" / "a.json").write_text("guardtrellis")
    (root / ".github" / "hooks" / "c.txt").write_text("guardtrellis")
    if hasattr(os, "mkfifo"):  # POSIX: a FIFO is never waited on (Windows has none)
        os.mkfifo(root / ".cursorignore")
    assert _shell.guardtrellis_files(str(root)) == [
        ".claude/settings.json",
        ".github/hooks/a.json",
        ".github/hooks/b.json",
    ]


THEIRS = '{"hooks": {"PreToolUse": "guardtrellis hook claude-code"}, "theirs": 1}\n'


@pytest.fixture
def conflicted(tmp_path: Path) -> Path:
    """The host config in a merge conflict, its work-tree file set to one side's blob."""
    root = tmp_path / "conflict"
    root.mkdir()
    (root / ".claude").mkdir()
    (root / HOST_CONFIG).write_text(INSTALLED)
    _git(tmp_path, root, "init", "-q", "-b", "main")
    _git(tmp_path, root, "add", "-A")
    _git(tmp_path, root, "commit", "-qm", "base")
    _git(tmp_path, root, "checkout", "-qb", "other")
    (root / HOST_CONFIG).write_text(THEIRS)
    _git(tmp_path, root, "commit", "-qam", "theirs")
    _git(tmp_path, root, "checkout", "-q", "main")
    (root / HOST_CONFIG).write_text(INSTALLED.replace("}}", '}, "ours": 1}'))
    _git(tmp_path, root, "commit", "-qam", "ours")
    done = subprocess.run(
        ["git", "-C", str(root), "merge", "-q", "other"],
        capture_output=True,
        env={
            **os.environ,
            "GIT_CEILING_DIRECTORIES": str(tmp_path),
            "HOME": str(tmp_path / "home"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(tmp_path / "home" / "gitconfig"),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        },
        timeout=60,
        check=False,
    )
    assert done.returncode != 0  # the conflict
    (root / HOST_CONFIG).write_text(THEIRS)  # resolved by hand, not yet added
    return root


@pytest.mark.parametrize("command", ["git reset --hard", "git checkout -f", "git stash"])
def test_a_host_config_in_conflict_is_never_compared_with_one_side(isolate, conflicted, command):
    # Its index holds three stages and no single entry: a discarding command could write
    # any of them, so it is not let through because the file equals one side.
    assert _selfprotect._shell(command, str(conflicted), ()) is not None
