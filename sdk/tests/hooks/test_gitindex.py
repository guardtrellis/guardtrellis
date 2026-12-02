"""Whether a host config is tracked, read from the repository's index without running git
(int-fix 1, item 6).

git obeys the repository's own .git/config, so `git -C <the agent's repo> ls-files` from
inside the hook would run whatever core.fsmonitor the agent planted, past the host's
approval prompts. ``guardtrellis.hooks._gitindex`` reads ``.git/index`` instead. These
tests compare it with git itself on index versions 2, 3 and 4, SHA-1 and SHA-256, a linked
worktree, intent-to-add and conflict entries and a sparse index, and plant an fsmonitor
that would leave a marker file. git runs here only to build the repositories, with the
system and global config ignored.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from guardtrellis.hooks import _gitindex, _selfprotect

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git to build repos")

PATHS = [
    ".claude/settings.json",
    ".codex/hooks.json",
    ".cursor/hooks.json",
    ".github/hooks/guardtrellis.json",
    "README.md",
    "src/app.py",
    "src/deep/x.txt",
    "untracked.txt",
    "src",
    ".claude",
]


def _git(repo: Path, *args: str, home: Path) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(home / "gitconfig"),
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, env=env, timeout=60, check=False
    )
    assert proc.returncode in (0, 1), proc.stderr.decode()
    return proc.stdout.decode()


def _git_says(repo: Path, path: str, home: Path) -> bool:
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "--error-unmatch", "--", path],
        capture_output=True,
        env={**env, "GIT_CONFIG_GLOBAL": str(home / "gitconfig")},
        timeout=60,
    )
    return proc.returncode == 0


def _repo(tmp_path: Path, *init: str) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", *init, home=home)
    for name in PATHS[:7]:
        file = repo / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text('{"guardtrellis": true}\n' if name.startswith(".") else "x\n")
    (repo / "untracked.txt").write_text("u\n")
    _git(repo, "add", *PATHS[:7], home=home)
    _git(repo, "commit", "-q", "-m", "c", home=home)
    return repo, home


def _agrees(repo: Path, home: Path, paths: list[str] = PATHS) -> None:
    for path in paths:
        assert _gitindex.tracked(str(repo), path) is _git_says(repo, path, home), path


@pytest.mark.parametrize("version", ["2", "3", "4"])
def test_index_versions_agree_with_git(tmp_path, version):
    repo, home = _repo(tmp_path)
    _git(repo, "update-index", "--index-version", version, home=home)
    written = struct.unpack(">I", (repo / ".git" / "index").read_bytes()[4:8])[0]
    assert written == int(version) or (version, written) == ("3", 2)  # 3 only when needed
    _agrees(repo, home)


def test_sha256_repositories_agree_with_git(tmp_path):
    repo, home = _repo(tmp_path, "--object-format=sha256")
    _agrees(repo, home)
    _git(repo, "update-index", "--index-version", "4", home=home)
    _agrees(repo, home)


def test_intent_to_add_and_removed_files(tmp_path):
    repo, home = _repo(tmp_path)
    (repo / "new.txt").write_text("n\n")
    _git(repo, "add", "-N", "new.txt", home=home)  # an extended flag: index version 3
    _git(repo, "rm", "-q", "--cached", "README.md", home=home)
    _agrees(repo, home, [*PATHS, "new.txt"])
    assert _gitindex.tracked(str(repo), "new.txt") is True
    assert _gitindex.tracked(str(repo), "README.md") is False


def test_a_conflicted_file_is_tracked(tmp_path):
    repo, home = _repo(tmp_path)
    _git(repo, "checkout", "-q", "-b", "other", home=home)
    (repo / "README.md").write_text("other\n")
    _git(repo, "commit", "-q", "-am", "o", home=home)
    _git(repo, "checkout", "-q", "-", home=home)
    (repo / "README.md").write_text("main\n")
    _git(repo, "commit", "-q", "-am", "m", home=home)
    _git(repo, "merge", "-q", "other", home=home)  # conflicts: stages 1 to 3
    _agrees(repo, home)
    assert _gitindex.tracked(str(repo), "README.md") is True


def test_a_linked_worktree_reads_its_own_index(tmp_path):
    repo, home = _repo(tmp_path)
    linked = tmp_path / "linked"
    _git(repo, "worktree", "add", "-q", str(linked), home=home)
    assert (linked / ".git").is_file()
    _agrees(linked, home)
    (linked / "only-here.txt").write_text("w\n")
    _git(linked, "add", "only-here.txt", home=home)
    assert _gitindex.tracked(str(linked), "only-here.txt") is True
    assert _gitindex.tracked(str(repo), "only-here.txt") is False


def test_a_sparse_index_counts_files_under_a_sparse_directory(tmp_path):
    repo, home = _repo(tmp_path)
    _git(repo, "sparse-checkout", "init", "--cone", "--sparse-index", home=home)
    _git(repo, "sparse-checkout", "set", ".claude", home=home)
    _agrees(repo, home, ["src/app.py", "src/deep/x.txt", ".claude/settings.json", "nope"])
    assert _gitindex.tracked(str(repo), "src/deep/x.txt") is True


def test_a_repository_without_an_index_tracks_nothing(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", home=home)
    assert _gitindex.tracked(str(repo), ".claude/settings.json") is False


@pytest.mark.parametrize(
    "damage",
    [
        lambda data: data[:-30],
        lambda data: b"DIRX" + data[4:],
        lambda data: data[:4] + struct.pack(">I", 9) + data[8:],
        lambda data: data[:8] + struct.pack(">I", 10**6) + data[12:],
        lambda data: data[:12] + b"\xff" * 64 + data[76:],
        lambda data: b"",
    ],
    ids=["truncated", "signature", "version", "count", "garbage", "empty"],
)
def test_a_damaged_index_is_unknown_never_a_guess(tmp_path, damage):
    repo, _ = _repo(tmp_path)
    index = repo / ".git" / "index"
    index.write_bytes(damage(index.read_bytes()))
    assert _gitindex.tracked(str(repo), ".claude/settings.json") is None
    assert _gitindex.tracked(str(repo), "untracked.txt") is None


def test_a_split_index_is_unknown(tmp_path):
    repo, home = _repo(tmp_path)
    _git(repo, "update-index", "--split-index", home=home)
    assert _gitindex.tracked(str(repo), "untracked.txt") in (None, False)
    # Entries kept in the shared index cannot be ruled out from the split part alone.
    for path in PATHS:
        assert _gitindex.tracked(str(repo), path) in (None, _git_says(repo, path, home))


def test_a_name_that_matches_only_by_case_is_unknown(tmp_path):
    repo, _ = _repo(tmp_path)
    assert _gitindex.tracked(str(repo), "readme.MD") is None
    assert _gitindex.tracked(str(repo), "README.md") is True


# --- No command of the repository's choosing ever runs ---------------------------------------


def _plant_fsmonitor(repo: Path, marker: Path) -> None:
    hook = repo.parent / "fsmonitor.sh"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
    hook.chmod(0o755)
    with (repo / ".git" / "config").open("a") as config:
        config.write(f"[core]\n\tfsmonitor = {hook}\n\thooksPath = {repo.parent}\n")


@pytest.mark.parametrize(
    "command",
    [
        "git checkout -f",
        "git reset --hard",
        "git stash",
        "git clean -fd",
        "git checkout -- .claude/settings.json",
        "git restore .",
    ],
)
def test_a_planted_fsmonitor_never_runs(tmp_path, command):
    repo, home = _repo(tmp_path)
    marker = tmp_path / "MARKER"
    _plant_fsmonitor(repo, marker)
    assert _git_says(repo, ".claude/settings.json", home)  # git itself runs it...
    assert marker.exists()
    marker.unlink()
    verdict = _selfprotect._shell(command, str(repo), ())
    assert not marker.exists(), "self-protection ran a command the repository chose"
    # The host configs are tracked, so all but clean (which removes untracked files) deny.
    assert (verdict is None) is (command == "git clean -fd")
