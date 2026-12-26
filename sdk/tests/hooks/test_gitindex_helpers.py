"""The git index reader's helpers, called directly against hand-made git directories:
which paths git refuses to check out, how file systems that fold names see a component,
8.3 short names, whether HEAD names a commit (loose, packed, detached, linked worktrees),
and whether a work-tree file differs from its index entry (symlinks and CRLF included)."""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

import pytest

from guardtrellis.hooks import _gitindex


@pytest.mark.parametrize(
    ("path", "verdict"),
    [
        (b".claude/settings.json", None),
        (b"src/app.py", None),
        (b"/.claude/settings.json", "refused"),
        (b"a//b", "refused"),
        (b"a/", "refused"),
        (b"", "refused"),
        (b"a/./b", "refused"),
        (b"a/../b", "refused"),
        (b".git/config", "refused"),
        (b"a/.GIT/config", "refused"),
        (b"a/.git./config", "refused"),
        (b"a/.git /config", "refused"),
        (b"a/git~1/config", "refused"),
        (b"a/.git:stream/config", "refused"),
        (b"\xff/git~1/config", "refused"),  # bytes that are not UTF-8 are still read
        (b".gitignore", None),
        (b"a/.github/x", None),
        (b"a/" + b"x" * 256, "too_large"),
        (b"a/" + b"x" * 255, None),
    ],
)
def test_paths_git_refuses_to_check_out(path, verdict):
    assert _gitindex._judge(path, 0o100644) == verdict


def test_a_directory_entry_must_end_with_a_slash():
    assert _gitindex._judge(b".claude/", 0o040000) is None
    assert _gitindex._judge(b".claude", 0o040000) == "malformed"


def test_only_the_changed_part_of_a_v4_path_is_read():
    path = b"/abs/" + b"ok/" * 3 + b"name"
    assert _gitindex._judge(path, 0o100644) == "refused"
    assert _gitindex._judge(path, 0o100644, start=len(path) - 2) is None  # only "name" is new


@pytest.mark.parametrize(
    ("name", "folded"),
    [
        ("Settings.JSON", "settings.json"),
        ("settings.json:stream", "settings.json"),
        ("settings.json. .", "settings.json"),
        ("...", "..."),  # nothing left once trimmed: kept
        ("Ｓettings", "ｓettings"),  # non-ASCII: casefolded and NFC
        ("é", "é"),
        ("a‌b", "ab"),  # an HFS+-ignorable code point is dropped
    ],
)
def test_components_are_compared_as_folding_file_systems_see_them(name, folded):
    assert _gitindex._component(name) == folded


@pytest.mark.parametrize(
    ("entry", "wanted", "same"),
    [
        (".CLAUDE", ".claude", True),
        ("CLAUDE~1", ".claude", True),  # an 8.3 short name
        ("claude~2", ".claude", True),
        ("SETTIN~1.JSO", "settings.json", True),
        ("CODEX~1", ".claude", False),
        ("CLAUDE~1", "...", False),  # nothing to compare the short name with
        ("other", ".claude", False),
        ("MY~1", "my file", True),  # spaces are dropped from the long name
        ("MYFILE~1", "my file", True),
        ("MYFILE~1", "my folder", False),
    ],
)
def test_names_match_case_insensitively_and_by_short_name(entry, wanted, same):
    assert _gitindex._same_name(entry, wanted) is same


@pytest.mark.parametrize(
    ("head", "length", "cut"),
    [
        (b"a/b/c", 5, b"a/b/c"),  # the name is whole
        (b"a/b/c", 9, b"a/b/"),  # longer: back to the last complete component
        (b"abc", 9, b""),
    ],
)
def test_a_cut_name_is_read_to_its_last_whole_component(head, length, cut):
    assert _gitindex._whole_components(head, length) == cut


# --- Whether HEAD names a commit -----------------------------------------------------------------


@pytest.fixture
def gitdir(tmp_path: Path) -> Path:
    path = tmp_path / ".git"
    (path / "refs" / "heads").mkdir(parents=True)
    return path


def test_a_branch_without_a_ref_has_no_commits(gitdir):
    (gitdir / "HEAD").write_text("ref: refs/heads/main\n")
    assert _gitindex._has_commits(str(gitdir)) is False


def test_a_loose_ref_is_a_commit(gitdir):
    (gitdir / "HEAD").write_text("ref: refs/heads/main\n")
    (gitdir / "refs" / "heads" / "main").write_text("ab" * 20 + "\n")
    assert _gitindex._has_commits(str(gitdir)) is True


def test_a_packed_ref_is_a_commit(gitdir):
    (gitdir / "HEAD").write_text("ref: refs/heads/main\n")
    (gitdir / "packed-refs").write_text(f"{'ab' * 20} refs/heads/main\n")
    assert _gitindex._has_commits(str(gitdir)) is True
    (gitdir / "packed-refs").write_text(f"{'ab' * 20} refs/heads/mainline\n")
    assert _gitindex._has_commits(str(gitdir)) is True  # a prefix match counts: precise side


@pytest.mark.parametrize(
    ("text", "commit"),
    [("ab" * 20, True), ("ab" * 32, True), ("AB" * 20, False), ("ab" * 19, False), ("x", False)],
)
def test_a_detached_head_is_a_commit_only_as_a_lowercase_object_id(gitdir, text, commit):
    (gitdir / "HEAD").write_text(text + "\n")
    assert _gitindex._has_commits(str(gitdir)) is commit


def test_a_reftable_repository_is_assumed_to_have_commits(gitdir):
    (gitdir / "HEAD").write_text("ref: refs/heads/.invalid\n")
    assert _gitindex._has_commits(str(gitdir)) is True
    (gitdir / "HEAD").write_text("ref: refs/heads/main\n")
    (gitdir / "reftable").mkdir()
    assert _gitindex._has_commits(str(gitdir)) is True


@pytest.mark.parametrize("pointer", ["../..", "ABSOLUTE"])
def test_a_linked_worktree_reads_refs_from_its_common_directory(gitdir, pointer):
    worktree = gitdir / "worktrees" / "wt"
    worktree.mkdir(parents=True)
    (worktree / "HEAD").write_text("ref: refs/heads/feature\n")
    (worktree / "commondir").write_text((str(gitdir) if pointer == "ABSOLUTE" else pointer) + "\n")
    assert _gitindex._has_commits(str(worktree)) is False
    (gitdir / "refs" / "heads" / "feature").write_text("cd" * 20 + "\n")
    assert _gitindex._has_commits(str(worktree)) is True


def test_no_head_means_no_commits(gitdir):
    assert _gitindex._has_commits(str(gitdir)) is False


# --- Whether a work-tree file differs from its index entry ---------------------------------------


def _blob_id(content: bytes, size: int = 20) -> bytes:
    digest = hashlib.sha256 if size == 32 else hashlib.sha1
    return digest(b"blob %d\0" % len(content) + content).digest()


def _report(name: str, oid: bytes | None, size: int = 20) -> _gitindex.Report:
    report = _gitindex.Report(states={}, ids={} if oid is None else {name: oid}, problem=None)
    report.hash_size = size
    return report


@pytest.mark.parametrize("size", [20, 32])
def test_a_file_equal_to_its_blob_does_not_differ(tmp_path, size):
    (tmp_path / "f").write_bytes(b"one\n")
    assert (
        _gitindex.worktree_differs(str(tmp_path), "f", _report("f", _blob_id(b"one\n", size), size))
        is False
    )
    assert (
        _gitindex.worktree_differs(str(tmp_path), "f", _report("f", _blob_id(b"two\n", size), size))
        is True
    )


def test_crlf_in_the_work_tree_over_an_lf_blob_does_not_differ(tmp_path):
    (tmp_path / "f").write_bytes(b"a\r\nb\r\n")
    assert (
        _gitindex.worktree_differs(str(tmp_path), "f", _report("f", _blob_id(b"a\nb\n"))) is False
    )
    assert _gitindex.worktree_differs(str(tmp_path), "f", _report("f", _blob_id(b"a\nc\n"))) is True


def test_a_symlink_is_compared_by_its_target(tmp_path):
    (tmp_path / "link").symlink_to("target/path")
    oid = _blob_id(os.fsencode("target/path"))
    assert _gitindex.worktree_differs(str(tmp_path), "link", _report("link", oid)) is False
    assert (
        _gitindex.worktree_differs(str(tmp_path), "link", _report("link", _blob_id(b"x"))) is True
    )


def test_a_deleted_or_unreadable_file_differs_and_no_entry_is_unknown(tmp_path):
    assert _gitindex.worktree_differs(str(tmp_path), "gone", _report("gone", _blob_id(b""))) is True
    (tmp_path / "dir").mkdir()
    assert _gitindex.worktree_differs(str(tmp_path), "dir", _report("dir", _blob_id(b""))) is True
    assert _gitindex.worktree_differs(str(tmp_path), "f", _report("f", None)) is None


@pytest.mark.parametrize(
    ("config", "size"),
    [
        (
            b"[extensions]\n\tworktreeConfig = true\n\tobjectformat = sha256\n",
            32,
        ),  # after another key
        (b"[core]\n\tbare = false\n[extensions]\n\tobjectformat = sha256\n", 32),
        (b"[extensions] objectformat = sha256\n", 32),  # on the header's line
        (b"[extensions]\n; objectformat = sha256\n# objectformat = sha256\n", 20),
        (b"[extensions]\n\tobjectformat\n", None),  # a key without a value
    ],
)
def test_the_object_format_is_found_among_other_lines(config, size):
    assert _gitindex.object_format(config) == size


def test_outside_a_repository_every_path_is_unknown_and_unreadable(tmp_path):
    answer = _gitindex.report(str(tmp_path / "nowhere"), [".claude/settings.json"])
    assert answer.problem == "unreadable"
    assert answer.states == {".claude/settings.json": None}


def test_a_repository_where_nothing_was_ever_added_tracks_nothing(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    answer = _gitindex.report(str(tmp_path), [".claude/settings.json"])
    assert answer.problem is None
    assert answer.states == {".claude/settings.json": _gitindex.ABSENT}


def test_a_missing_index_with_commits_is_unknown(tmp_path):
    (tmp_path / ".git" / "refs" / "heads").mkdir(parents=True)
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (tmp_path / ".git" / "refs" / "heads" / "main").write_text("ab" * 20 + "\n")
    answer = _gitindex.report(str(tmp_path), [".claude/settings.json"])
    assert answer.problem == "missing"
    assert answer.states == {".claude/settings.json": None}


def test_a_file_is_read_up_to_its_limit_and_refused_past_it(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"x" * 10)
    assert _gitindex._read(str(path), 10) == b"x" * 10
    assert _gitindex._read(str(path), 9) is None
    assert _gitindex._read(str(tmp_path / "missing"), 10) is None
    assert _gitindex._read(str(tmp_path), 10) is None  # a directory


def test_split_index_bitmap_keeps_positions_across_runs_and_literals():
    # One empty word, bits 0 and 63 of a literal, one full word, then bit 2.
    run_and_literal = (1 << 33) | (1 << 1)
    words = (run_and_literal, (1 << 63) | 1, run_and_literal | 1, 4)
    data = struct.pack(">II4QI", 256, len(words), *words, 2)
    end, positions = _gitindex._ewah(b"prefix" + data, 6)
    assert end == 6 + len(data)
    assert list(positions) == [64, 127, *range(128, 192), 194]


@pytest.mark.parametrize(("encoded", "value"), [(b"\x81\x01", 257), (b"\x80\x80\x02", 16514)])
def test_v4_prefix_length_leaves_the_stream_at_the_name(tmp_path, encoded, value):
    path = tmp_path / "entry"
    path.write_bytes(encoded + b"file\0")
    with path.open("rb") as handle:
        stream = _gitindex._Stream(handle.fileno(), path.stat().st_size)
        assert stream.varint() == value
        assert stream.offset == len(encoded)


def test_fallback_read_respects_offset_and_count_even_after_a_short_read(tmp_path, monkeypatch):
    path = tmp_path / "letters"
    path.write_bytes(b"abcdefgh")
    read = os.read
    with path.open("rb") as handle, monkeypatch.context() as patch:
        patch.delattr(os, "pread", raising=False)
        patch.setattr(os, "read", lambda fd, count: read(fd, min(count, 2)))
        assert _gitindex._pread(handle.fileno(), 3, 1) == b"bcd"
        assert _gitindex._pread(handle.fileno(), 1, 6) == b"g"
        assert _gitindex._pread(handle.fileno(), 3, 7) == b"h"


def test_a_file_larger_than_one_read_is_read_whole(tmp_path):
    path = tmp_path / "big"
    data = bytes(range(256)) * 4097 + b"tail"  # just over 1 MiB: two reads
    path.write_bytes(data)
    assert _gitindex._read(str(path), 2 << 20) == data
