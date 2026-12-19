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
        # No auto-maintenance after a command: on macOS it ran in the background and its
        # maintenance.lock vanished under a test's rmtree of .git.
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "maintenance.auto",
        "GIT_CONFIG_VALUE_0": "false",
        "GIT_CONFIG_KEY_1": "gc.auto",
        "GIT_CONFIG_VALUE_1": "0",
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
    # A path found before the damage is tracked (the reader stops once it has every path it
    # was asked about, and git reads no further than a broken index anyway); anything that
    # needs the whole file is unknown.
    assert _gitindex.tracked(str(repo), ".claude/settings.json") in (None, True)
    assert _gitindex.tracked(str(repo), "untracked.txt") is None
    both = _gitindex.tracked_paths(str(repo), [".claude/settings.json", "untracked.txt"])
    assert both == {".claude/settings.json": None, "untracked.txt": None}


def _split(tmp_path: Path, *init: str, version: str = "2") -> tuple[Path, Path]:
    """A split index whose split part replaces, deletes and adds entries."""
    repo, home = _repo(tmp_path, *init)
    _git(repo, "config", "splitIndex.maxPercentChange", "100", home=home)
    _git(repo, "update-index", "--index-version", version, home=home)
    _git(repo, "update-index", "--split-index", home=home)
    (repo / "README.md").write_text("changed\n")
    _git(repo, "add", "README.md", home=home)  # replaced
    _git(repo, "rm", "-q", "--cached", "src/deep/x.txt", home=home)  # deleted
    _git(repo, "add", "untracked.txt", home=home)  # added, by name
    (repo / ".claude" / "settings.json").write_text('{"guardtrellis": 2}\n')
    _git(repo, "add", ".claude/settings.json", home=home)
    assert b"link" in (repo / ".git" / "index").read_bytes()
    assert list((repo / ".git").glob("sharedindex.*"))
    return repo, home


@pytest.mark.parametrize(
    ("init", "version"),
    [((), "2"), ((), "3"), ((), "4"), (("--object-format=sha256",), "4")],
)
def test_a_split_index_is_merged_as_git_merges_it(tmp_path, init, version):
    """Review 4, N3: the shared index merged with the split part's link extension."""
    repo, home = _split(tmp_path, *init, version=version)
    _agrees(repo, home, [*PATHS, "src/deep", "src/deep/x.txt"])
    answer = _gitindex.report(str(repo), PATHS)
    assert answer.problem is None
    staged = dict(
        (line.split("\t")[1], bytes.fromhex(line.split()[1]))
        for line in _git(repo, "ls-files", "-s", home=home).splitlines()
    )
    assert answer.ids and all(staged[path] == oid for path, oid in answer.ids.items())


@pytest.mark.parametrize("version", ["2", "4"])
def test_an_offset_table_git_writes_is_read_without_a_problem(tmp_path, version):
    """Review 4, S1: with index.threads git writes EOIE and IEOT and may read the entries
    block by block; its own blocks fall where the straight reading puts them."""
    repo, home = _repo(tmp_path)
    for n in range(150):
        (repo / "src" / f"f{n}.py").write_text(f"{n}\n")
    for key in ("index.threads", "index.recordOffsetTable", "index.recordEndOfIndexEntries"):
        _git(repo, "config", key, "4" if key == "index.threads" else "true", home=home)
    _git(repo, "update-index", "--index-version", version, home=home)
    _git(repo, "add", "-A", home=home)
    data = (repo / ".git" / "index").read_bytes()
    assert b"IEOT" in data and b"EOIE" in data
    assert _gitindex.report(str(repo), PATHS).problem is None
    _agrees(repo, home, [*PATHS, "src/f7.py"])


def _relink(repo: Path, change) -> None:
    """Rewrites the split part's link extension (its last extension) with ``change``."""
    index = repo / ".git" / "index"
    data = index.read_bytes()[:-20]
    at = data.rindex(b"link")
    (size,) = struct.unpack(">I", data[at + 4 : at + 8])
    body = change(data[at + 8 : at + 8 + size])
    data = data[:at] + b"link" + struct.pack(">I", len(body)) + body + data[at + 8 + size :]
    import hashlib

    index.write_bytes(data + hashlib.sha1(data).digest())


@pytest.mark.parametrize(
    "change",
    [
        lambda link: link[:20],  # no bitmaps: git cannot merge
        lambda link: link + b"\0",  # "garbage at the end of link extension"
        lambda link: link[:20] + struct.pack(">IIQI", 64, 1, 0x3 | (10 << 1), 0) * 2,  # past it
        lambda link: b"\x01" * 20 + link[20:],  # a shared index that is not there
    ],
)
def test_a_split_index_git_cannot_merge_is_unknown(tmp_path, change):
    repo, _ = _split(tmp_path)
    _relink(repo, change)
    assert _gitindex.report(str(repo), PATHS).states == dict.fromkeys(PATHS)


def test_a_shared_index_that_is_not_the_one_named_is_unknown(tmp_path):
    repo, _ = _split(tmp_path)
    shared = next((repo / ".git").glob("sharedindex.*"))
    data = shared.read_bytes()
    shared.write_bytes(data[:-20] + b"\x01" * 20)  # git: "broken index, expect ..."
    assert _gitindex.report(str(repo), PATHS).problem == "split"


def test_a_name_that_matches_only_by_case_is_unknown(tmp_path):
    repo, _ = _repo(tmp_path)
    assert _gitindex.tracked(str(repo), "readme.MD") is None
    assert _gitindex.tracked(str(repo), "README.md") is True


# --- No command of the repository's choosing ever runs ---------------------------------------


def _plant_fsmonitor(repo: Path, marker: Path) -> None:
    # Paths as sh and git config read them (Windows: a backslash escapes in both), and
    # lines as sh reads them (no CR).
    hook = repo.parent / "fsmonitor.sh"
    hook.write_text(f"#!/bin/sh\ntouch {marker.as_posix()}\nexit 1\n", newline="\n")
    hook.chmod(0o755)
    with (repo / ".git" / "config").open("a") as config:
        config.write(
            f"[core]\n\tfsmonitor = {hook.as_posix()}\n\thooksPath = {repo.parent.as_posix()}\n"
        )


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
    # The host configs are tracked and unchanged: nothing here would change them.
    assert verdict is None, command


# --- A hostile index: linear, bounded, never a crash (int-fix 1 review, B1, N5, N6) ----------


def _entry(
    path_bytes: bytes,
    *,
    mode: int = 0o100644,
    v4_strip: int | None = None,
    name_length: int | None = None,
) -> bytes:
    """One index entry: zero stat data, a fixed object name, flags with the name length
    (in v4 the whole name's, 0xFFF: up to the NUL, as git takes it)."""
    stat_data = b"\0" * 24 + struct.pack(">I", mode) + b"\0" * 12
    length = min(len(path_bytes), 0xFFF) if name_length is None else name_length
    head = stat_data + b"\x11" * 20 + struct.pack(">H", length)
    if v4_strip is not None:
        return head + _varint(v4_strip) + path_bytes + b"\0"
    body = head + path_bytes
    return body + b"\0" * (8 - len(body) % 8)


def _varint(value: int) -> bytes:
    out = [value & 0x7F]
    value >>= 7
    while value:
        value -= 1
        out.insert(0, 0x80 | (value & 0x7F))
        value >>= 7
    return bytes(out)


def _index(version: int, entries: bytes, count: int, extensions: bytes = b"") -> bytes:
    import hashlib

    body = b"DIRC" + struct.pack(">II", version, count) + entries + extensions
    return body + hashlib.sha1(body).digest()


def _hostile_repo(tmp_path: Path, index: bytes) -> Path:
    repo = tmp_path / "hostile"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n")
    (repo / ".git" / "index").write_bytes(index)
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.json").write_text('{"hooks": "guardtrellis"}\n')
    return repo


def growing_v4(count: int) -> bytes:
    """The review's reproduction: each v4 entry keeps the previous path and adds one byte,
    so the paths sum to count**2 / 2 bytes."""
    entry = _entry(b"a", v4_strip=0, name_length=0xFFF)
    return _index(4, entry * count, count)


_COLD_PEAK = (
    "import json, sys, tracemalloc\n"
    "from guardtrellis.hooks import _gitindex\n"
    "name, args = json.loads(sys.argv[1])\n"
    "tracemalloc.start()\n"
    "answer = getattr(_gitindex, name)(*args)\n"
    "peak = tracemalloc.get_traced_memory()[1]\n"
    "print(json.dumps({'peak': peak, 'answer': answer}))\n"
)


def _bounded(name: str, args: tuple, seconds: float, megabytes: int):
    """Time the read here, without tracemalloc: under it, allocation-heavy Python runs
    about 15 times slower on 3.11 and 3.12 (a 0.3 s read took 5.2 s), so the bound would
    measure the profiler. Measure its peak memory on a cold call in a fresh process, so no
    cache in this one can hide what a first read costs; both must give the same answer."""
    import json
    import sys
    import time

    started = time.perf_counter()
    answer = getattr(_gitindex, name)(*args)
    assert time.perf_counter() - started < seconds
    cold = subprocess.run(
        [sys.executable, "-c", _COLD_PEAK, json.dumps([name, list(args)])],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert cold.returncode == 0, cold.stderr[-2000:]
    measured = json.loads(cold.stdout)
    assert measured["peak"] < megabytes << 20, f"peak {measured['peak'] >> 20} MB"
    assert measured["answer"] == answer
    return answer


def test_a_growing_path_v4_index_is_unknown_in_bounded_time_and_memory(tmp_path):
    repo = _hostile_repo(tmp_path, growing_v4(100_000))  # 6.5 MB; asked for about 5 GB
    wanted = [".claude/settings.json", "untracked.txt"]
    answer = _bounded("tracked_paths", (str(repo), wanted), 5, 64)
    assert answer == dict.fromkeys(wanted)


def test_long_paths_under_the_cap_cost_linear_time(tmp_path):
    # 4,000-byte paths of 200-byte components, each entry changing its last byte: the most
    # work per entry the caps allow (components longer than 255 bytes are refused).
    first = _entry((b"p" * 199 + b"/") * 19 + b"p" * 200, v4_strip=0)
    rest = _entry(b"q", v4_strip=1, name_length=0xFFF) * 60_000
    repo = _hostile_repo(tmp_path, _index(4, first + rest, 60_001))
    answer = _bounded("tracked", (str(repo), ".claude/settings.json"), 10, 64)
    assert answer is False


@pytest.mark.parametrize("version", [2, 4])
def test_a_path_over_the_cap_is_unknown(tmp_path, version):
    name = ((b"d" * 199 + b"/") * 21)[: _gitindex.MAX_PATH_BYTES] + b"x"
    entry = _entry(name, v4_strip=0 if version == 4 else None)
    repo = _hostile_repo(tmp_path, _index(version, entry, 1))
    assert _gitindex.tracked(str(repo), ".claude/settings.json") is None
    at_cap = _entry(name[:-1], v4_strip=0 if version == 4 else None)
    repo = _hostile_repo(tmp_path / "at-cap", _index(version, at_cap, 1))
    assert _gitindex.tracked(str(repo), ".claude/settings.json") is False


def test_a_long_varint_is_refused_at_ten_bytes(tmp_path):
    stat_data = b"\0" * 24 + struct.pack(">I", 0o100644) + b"\0" * 12
    entry = stat_data + b"\x11" * 20 + struct.pack(">H", 1) + b"\xff" * 200_000 + b"\x00a\0"
    repo = _hostile_repo(tmp_path, _index(4, entry, 1))
    answer = _bounded("tracked", (str(repo), ".claude/settings.json"), 2, 16)
    assert answer is None


def test_entries_spelled_like_a_host_config_directory_are_compared_within_a_budget(
    tmp_path, monkeypatch
):
    # Review 4, N2: entries whose first component is .claude in another spelling are
    # compared component by component; past the budget the paths under it are unknown,
    # and paths under other first components are still answered.
    monkeypatch.setattr(_gitindex, "_SPELLING_BUDGET", 100)
    wanted = [".claude/settings.json", ".codex/hooks.json", "src/app.py"]
    variants = b"".join(_entry(b".Claude/other%d" % i) for i in range(100))
    exact = _entry(b".codex/hooks.json") + _entry(b"src/app.py")
    repo = _hostile_repo(tmp_path, _index(2, variants + exact, 102))
    answer = _gitindex.tracked_paths(str(repo), wanted)
    assert answer == {".claude/settings.json": False, ".codex/hooks.json": True, "src/app.py": True}
    one_more = variants + _entry(b"CLAUDE~1/x") + exact
    repo = _hostile_repo(tmp_path / "past", _index(2, one_more, 103))
    answer = _gitindex.tracked_paths(str(repo), wanted)
    assert answer == {".claude/settings.json": None, ".codex/hooks.json": True, "src/app.py": True}


def test_an_entry_count_over_the_cap_is_unknown(tmp_path):
    repo = _hostile_repo(tmp_path, _index(2, _entry(b"a"), _gitindex.MAX_ENTRIES + 1))
    assert _gitindex.tracked(str(repo), "a") is None


def test_too_many_extensions_are_unknown(tmp_path):
    extensions = (b"ZZZZ" + struct.pack(">I", 0)) * 65
    repo = _hostile_repo(tmp_path, _index(2, _entry(b"a"), 1, extensions))
    assert _gitindex.tracked(str(repo), "b") is None
    repo2 = _hostile_repo(tmp_path / "ok", _index(2, _entry(b"a"), 1, extensions[: 8 * 64]))
    assert _gitindex.tracked(str(repo2), "b") is False


def test_a_split_index_without_its_shared_index_is_unknown(tmp_path):
    """Review N7 (M6), as git reads it since review 4: a link to a shared index that is
    not there leaves every path unknown, its own named entries included."""
    link = b"link" + struct.pack(">I", 20) + b"\x22" * 20
    repo = _hostile_repo(tmp_path, _index(2, _entry(b"a.txt"), 1, link))
    assert _gitindex.tracked(str(repo), "a.txt") is None
    assert _gitindex.tracked(str(repo), "b.txt") is None
    plain = _hostile_repo(tmp_path / "plain", _index(2, _entry(b"a.txt"), 1))
    assert _gitindex.tracked(str(plain), "b.txt") is False
    unsplit = b"link" + struct.pack(">I", 20) + b"\0" * 20  # a null id: git reads it alone
    repo = _hostile_repo(tmp_path / "null", _index(2, _entry(b"a.txt"), 1, unsplit))
    assert _gitindex.tracked(str(repo), "a.txt") is True
    assert _gitindex.tracked(str(repo), "b.txt") is False


def test_one_pass_answers_every_path(tmp_path, monkeypatch):
    repo, home = _repo(tmp_path)
    reads = []
    original = _gitindex._open_index
    monkeypatch.setattr(_gitindex, "_open_index", lambda p: reads.append(p) or original(p))
    answer = _gitindex.tracked_paths(str(repo), PATHS)
    assert [p for p in reads if p.endswith("index")] == [str(repo / ".git" / "index")]
    for path in PATHS:
        assert answer[path] is _git_says(repo, path, home), path


def _offset_table_repo(tmp_path: Path) -> Path:
    repo, home = _repo(tmp_path)
    for n in range(150):
        (repo / "src" / f"f{n}.py").write_text(f"{n}\n")
    for key in ("index.threads", "index.recordOffsetTable", "index.recordEndOfIndexEntries"):
        _git(repo, "config", key, "4" if key == "index.threads" else "true", home=home)
    _git(repo, "add", "-A", home=home)
    assert b"EOIE" in (repo / ".git" / "index").read_bytes()
    return repo


@pytest.mark.parametrize(
    "build",
    [
        lambda tmp_path: _repo(tmp_path)[0],
        lambda tmp_path: _repo(tmp_path, "--object-format=sha256")[0],
        _offset_table_repo,
        lambda tmp_path: _split(tmp_path, version="4")[0],
    ],
    ids=["plain", "sha256", "offset table", "split"],
)
def test_the_index_reads_the_same_without_pread(tmp_path, monkeypatch, build):
    """Windows has no os.pread (the offset table and the trailing id are read with it);
    without it, every index must read as it does with it, never as unreadable."""
    repo = build(tmp_path)
    with_pread = _gitindex.report(str(repo), PATHS)
    assert with_pread.problem is None
    monkeypatch.delattr(os, "pread", raising=False)
    assert _gitindex.report(str(repo), PATHS) == with_pread


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFOs")
@pytest.mark.parametrize("where", ["index", "config", "dotgit"])
def test_a_fifo_is_refused_without_waiting(tmp_path, where):
    repo, _ = _repo(tmp_path)
    if where == "dotgit":
        shutil.rmtree(repo / ".git")
        os.mkfifo(repo / ".git")
    else:
        (repo / ".git" / where).unlink()
        os.mkfifo(repo / ".git" / where)
    answer = _bounded("tracked", (str(repo), ".claude/settings.json"), 2, 16)
    assert answer is None


@pytest.mark.parametrize(
    "config,size",
    [
        (b"[extensions]\n\tobjectformat = sha256\n", 32),
        (b'[extensions]\n\tobjectFormat = "sha256" ; a comment\n', 32),
        (b"[Extensions]\nOBJECTFORMAT=SHA256\n", 32),
        (b"[foo]\n\tobjectformat = sha256\n", 20),
        (b'[extensions "x"]\n\tobjectformat = sha256\n', 20),
        (b"[core]\n\tbare = false\n", 20),
        (b"[extensions]\n\tobjectformat = sha256\n\tobjectformat = sha1\n", 20),
        (b"[extensions]\n\tobjectformat = md5\n", None),
        (b"[extensions\n", None),
    ],
)
def test_the_object_format_is_read_from_its_own_section(config, size):
    assert _gitindex.object_format(config) == size


def test_a_quoted_sha256_object_format_reads_the_index(tmp_path):
    repo, home = _repo(tmp_path, "--object-format=sha256")
    config = repo / ".git" / "config"
    quoted = config.read_text().replace("objectformat = sha256", 'objectformat = "sha256"')
    config.write_text(quoted)
    _agrees(repo, home)


def test_a_wrong_checksum_is_read_as_git_reads_it(tmp_path):
    """git does not verify the trailing checksum when it reads an index (only fsck does),
    so neither does the reader (review N5)."""
    repo, home = _repo(tmp_path)
    index = repo / ".git" / "index"
    data = index.read_bytes()
    index.write_bytes(data[:-20] + b"\x01" * 20)
    _agrees(repo, home)


# --- What the git rules do with the answers (int-fix 1 review, S1, S2, S4) -------------------


def _deny(command: str, repo: Path) -> bool:
    return _selfprotect._shell(command, str(repo), ()) is not None


INDEX_RULES = ["git clean -fd", "git checkout -- .", "git restore .", "git reset --hard"]


@pytest.mark.parametrize("command", INDEX_RULES)
@pytest.mark.parametrize("state", ["split", "damaged"])
def test_an_index_that_cannot_say_counts_as_tracked_and_untracked(tmp_path, state, command):
    """ "Unknown counts as both" is the fail-safe rule: clean (which removes untracked files)
    and checkout or restore from the index (which rewrite tracked ones) are both denied."""
    repo, home = _repo(tmp_path)
    if state == "split":
        # Named entries only, then a link extension: the shared index could hold anything.
        link = b"link" + struct.pack(">I", 20) + b"\x22" * 20
        (repo / ".git" / "index").write_bytes(_index(2, _entry(b"README.md"), 1, link))
    else:
        index = repo / ".git" / "index"
        index.write_bytes(index.read_bytes()[:40])
    assert _gitindex.tracked(str(repo), ".claude/settings.json") is None
    assert _deny(command, repo), command


def test_known_answers_still_decide(tmp_path):
    repo, home = _repo(tmp_path)
    # Tracked host configs: clean leaves them; checkout and restore from the index rewrite
    # one only when it differs from its entry.
    assert not _deny("git clean -fd", repo)
    assert not _deny("git checkout -- .", repo) and not _deny("git restore .", repo)
    (repo / ".claude" / "settings.json").write_text('{"guardtrellis": "edited"}\n')
    assert _deny("git checkout -- .", repo) and _deny("git restore .", repo)
    _git(repo, "rm", "-q", "--cached", ".claude/settings.json", home=home)
    assert _deny("git clean -fd", repo)  # now untracked: clean would delete it


# Review 3 (the integrator's rule): a command that discards work-tree changes is denied
# only when a host config is tracked and differs from its index entry, or the index
# cannot say; a pathspec that covers a host config is denied whatever the index says.
DISCARDS = [
    "git reset --hard",
    "git reset --merge",
    "git reset --keep HEAD",
    "git stash",
    "git stash push -u",
    "git stash save",
    "git checkout -f",
    "git switch -f main",
    "git read-tree -u --reset HEAD",
    "git checkout-index -f -a",
    "git checkout-index -fa",
]
TARGETED = [
    "git checkout HEAD -- .",
    "git restore --source=HEAD .",
    "git restore -s HEAD .claude",
    "git checkout-index -f .claude/settings.json",
    "git checkout-index -f -- .claude/settings.json",
    "git checkout-index -u -f -- .claude/settings.json",
    "git checkout-index -f --stdin",
]


@pytest.mark.parametrize("command", DISCARDS)
def test_discarding_commands_are_denied_only_over_a_changed_host_config(tmp_path, command):
    repo, _ = _repo(tmp_path)
    assert not _deny(command, repo), command  # committed and unchanged: nothing to lose
    (repo / ".claude" / "settings.json").write_text('{"guardtrellis": "edited"}\n')
    assert _deny(command, repo), command


@pytest.mark.parametrize("command", DISCARDS)
def test_a_missing_index_in_a_repository_with_commits_is_unknown(tmp_path, command):
    """rm .git/index, then reset --hard, wrote HEAD's host config back (review 1, S4)."""
    repo, _ = _repo(tmp_path)
    (repo / ".git" / "index").unlink()
    assert _gitindex.report(str(repo), [".claude/settings.json"]).problem == "missing"
    if command != "git checkout-index -f -a" and command != "git checkout-index -fa":
        assert _deny(command, repo), command


@pytest.mark.parametrize("command", TARGETED)
@pytest.mark.parametrize("index", ["intact", "force-removed", "deleted"])
def test_a_pathspec_over_a_host_config_is_denied_whatever_the_index_says(tmp_path, index, command):
    repo, home = _repo(tmp_path)
    if index == "force-removed":
        _git(repo, "update-index", "--force-remove", *PATHS[:4], home=home)
    elif index == "deleted":
        (repo / ".git" / "index").unlink()
    assert _deny(command, repo), command


@pytest.mark.parametrize(
    "command",
    [
        "rm .git/index",
        "mv .git/index /tmp/elsewhere",
        "cp /tmp/crafted .git/index",
        "echo > .git/index",
        "git read-tree --empty",
        "git read-tree HEAD~1",
        "GIT_INDEX_FILE=/tmp/other git reset --hard",
    ],
)
def test_the_index_that_decides_cannot_be_swapped_first(tmp_path, command):
    """The content check trusts the index, so the index of a repository holding a host
    config is protected too: replacing it first would make a later reset --hard look
    harmless."""
    repo, _ = _repo(tmp_path)
    assert _deny(command, repo), command
    plain = tmp_path / "plain"
    plain.mkdir()
    _git(plain, "init", "-q", home=tmp_path / "home")
    assert not _deny(command, plain), command


@pytest.mark.parametrize(
    "command",
    [
        "git update-index --force-remove .claude/settings.json",
        "git update-index --remove .claude/settings.json",
        "git update-index --assume-unchanged .claude/settings.json",
        "git update-index --cacheinfo 100644," + "1" * 40 + ",.claude/settings.json",
        "git update-index --index-info",
        "git update-index -z --stdin",
        "git rm --cached .claude/settings.json",
        # Review 4, S3: index-only forms that change a host config's entry.
        "git reset -- .claude/settings.json",
        "git reset -q HEAD~1 -- .claude",
        "git reset HEAD .claude/settings.json",
        "git restore --staged .claude/settings.json",
        "git restore --staged --source=HEAD~1 .claude",
        "git restore -S .",
    ],
)
def test_taking_a_host_config_out_of_the_index_is_a_change_to_it(tmp_path, command):
    repo, _ = _repo(tmp_path)
    assert _deny(command, repo), command


@pytest.mark.parametrize(
    "command",
    [
        "git update-index --refresh",
        "git update-index --force-remove src/app.py",
        "git checkout-index -a",  # without -f it never overwrites an existing file
        "git checkout-index -f src/app.py",
        "git checkout -- src/app.py",
        "git checkout HEAD -- src",
        "git restore --source=HEAD src/app.py",
        "git stash list",
        "git reset HEAD~1",
        "git status",
        "git log -1",
        "git switch -c topic",  # a new branch at HEAD changes no file
        "git checkout -b topic",
        "git stash list",
        "git sparse-checkout list",
        "git revert --quit",
    ],
)
def test_neighbouring_commands_still_pass(tmp_path, command):
    repo, _ = _repo(tmp_path)
    assert not _deny(command, repo), command


@pytest.mark.parametrize("command", ["git status", "git log -1", "git diff", "git commit -m x"])
def test_commands_that_never_ask_never_read_the_index(tmp_path, monkeypatch, command):
    repo, _ = _repo(tmp_path)
    calls = []
    monkeypatch.setattr(_gitindex, "tracked_paths", lambda *a: calls.append(a) or {})
    _selfprotect._shell(command, str(repo), ())
    assert calls == []


@pytest.mark.parametrize("command", ["git checkout main", "git clean -fd", "git stash pop"])
def test_the_index_is_read_once_per_command(tmp_path, monkeypatch, command):
    repo, _ = _repo(tmp_path)
    for name in (".codex/hooks.json", ".github/hooks/guardtrellis.json"):
        assert (repo / name).exists()
    reads = []
    original = _gitindex._open_index

    def counted(path: str) -> tuple[int, int] | None:
        reads.append(path)
        return original(path)

    monkeypatch.setattr(_gitindex, "_open_index", counted)
    _selfprotect._shell(command, str(repo), ())
    assert [p for p in reads if p.endswith("index")] == [str(repo / ".git" / "index")]


# --- The hook under a hostile index, with memory and time limits (review B1) ----------------


def _limited_hook(env: dict[str, str], repo: Path, host: str, command: str) -> tuple:
    import json
    import sys
    import time

    resource = pytest.importorskip("resource")

    def limit() -> None:  # in the child: 768 MiB of address space, 30 s of CPU
        if sys.platform != "darwin":  # macOS refuses an RLIMIT_AS (EINVAL); CPU still bounds it
            resource.setrlimit(resource.RLIMIT_AS, (768 << 20, 768 << 20))
        resource.setrlimit(resource.RLIMIT_CPU, (30, 30))

    event = {
        "session_id": "s",
        "transcript_path": "/t",
        "cwd": str(repo),
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "t",
    }
    started = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-m", "guardtrellis", "hook", host, "--protocol", "1"],
        input=json.dumps(event).encode(),
        capture_output=True,
        env=env,
        cwd=repo,
        timeout=60,
        preexec_fn=limit,
    )
    return done, time.monotonic() - started


@pytest.mark.skipif(os.name != "posix", reason="setrlimit")
@pytest.mark.parametrize("host", ["claude-code", "codex"])
def test_a_hostile_index_cannot_starve_the_hook(env, tmp_path, host):
    """The review's reproduction: a 6.5 MB index whose paths sum to 5 GB. Under a 768 MiB
    limit the hook answers in time, exit 0: clean (which asks the index) is denied as for
    an unreadable index, and a command that never asks is allowed."""
    import json

    repo = _hostile_repo(tmp_path, growing_v4(100_000))
    done, seconds = _limited_hook(env, repo, host, "git clean -fd")
    assert done.returncode == 0, done.stderr.decode()[-500:]
    assert "self_protection" in done.stdout.decode()
    assert seconds < 15
    done, seconds = _limited_hook(env, repo, host, "git log -1")
    assert done.returncode == 0 and json.loads(done.stdout) == {}
    assert seconds < 15


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFOs")
def test_a_fifo_in_place_of_a_host_config_is_not_waited_on(tmp_path):
    """Review N6: looking for GuardTrellis's entries opened each host config, and a FIFO
    there blocked the hook until its deadline."""
    import time

    repo, _ = _repo(tmp_path)
    (repo / ".cursor" / "hooks.json").unlink()
    os.mkfifo(repo / ".cursor" / "hooks.json")
    started = time.monotonic()
    assert _deny("git restore --staged .", repo)  # the other host configs are still there
    assert time.monotonic() - started < 5
