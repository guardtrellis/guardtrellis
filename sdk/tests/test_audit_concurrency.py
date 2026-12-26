"""Many hook processes append to one audit log at once (WS1.7): no torn or mixed lines, no
lost records, no extra rotation, and appends go on while a lock holder stalls."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from guardtrellis import audit

WRITERS = 6
RECORDS = 200
# Windows skips a record that cannot have the lock within LOCK_WAIT_S (POSIX appends without
# it). Six writers at once may cost a slow machine a few, never a noticeable share.
MAY_SKIP = WRITERS * RECORDS // 100 if os.name == "nt" else 0

_CHILD = textwrap.dedent(
    """
    import sys, time
    from pathlib import Path
    from guardtrellis import audit
    from guardtrellis.audit import _record, _store
    from guardtrellis.models import Decision, DecisionAction, Finding

    log, writer, records, max_bytes, backups, long_lines, lock_wait, gate = sys.argv[1:]
    writer, records, max_bytes, backups = int(writer), int(records), int(max_bytes), int(backups)
    if lock_wait != "default":
        _store.LOCK_WAIT_S = float(lock_wait)
    if long_lines == "1":
        # Lines at the 4 KB limit: codes past what fits are truncated with a marker.
        _record._known_code = lambda code: True
        codes = [f"code_{index:02d}_" + "x" * 56 for index in range(60)]
    else:
        codes = ["pii_email"]
    decision = Decision(
        action=DecisionAction.BLOCK,
        wanted=DecisionAction.BLOCK,
        policy="agent-default",
        kind="tool_args",
        findings=tuple(Finding(code) for code in codes),
    )
    Path(gate + f".ready{writer}").touch()
    while not Path(gate).exists():
        time.sleep(0.001)
    failed = 0
    for seq in range(records):
        failed += not audit.record(
            decision, host="claude-code", event="PreToolUse", policy="agent-default",
            duration_ms=writer * 100000 + seq, path=Path(log), max_bytes=max_bytes,
            backups=backups,
        )
    sys.exit(min(failed, 100))
    """
)

# Holds the rotation lock exclusively for a while, as a stalled hook would.
_STALLER = textwrap.dedent(
    """
    import fcntl, os, sys, time
    log, seconds, gate = sys.argv[1], float(sys.argv[2]), sys.argv[3]
    fd = os.open(log + ".lock", os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    print("held", flush=True)
    while not os.path.exists(gate):  # stall while the writers write
        time.sleep(0.001)
    before = open(log, "rb").read().count(b"\\n")
    time.sleep(seconds)
    after = open(log, "rb").read().count(b"\\n")
    print(before, after, flush=True)
    """
)


def _run_writers(
    log: Path,
    *,
    max_bytes: int,
    backups: int = 100,
    long_lines: bool = False,
    lock_wait: str = "30",
    stall_s: float = 0.0,
) -> tuple[int, int] | None:
    """Run the writers together; returns the staller's line counts (before, after)."""
    may_skip = MAY_SKIP if lock_wait == "default" else 0
    skipped = 0
    gate = log.parent.parent / "go"
    log.parent.parent.mkdir(parents=True, exist_ok=True)
    staller = None
    if stall_s:
        # A first record, from no writer, creates the folder, the log and the lock file.
        assert audit.record(
            None,
            host="claude-code",
            event="PreToolUse",
            policy="agent-default",
            duration_ms=WRITERS * 100000,
            action="allow",
            path=log,
            max_bytes=max_bytes,
            backups=backups,
        )
        staller = subprocess.Popen(
            [sys.executable, "-c", _STALLER, str(log), str(stall_s), str(gate)],
            stdout=subprocess.PIPE,
            text=True,
        )
        assert staller.stdout is not None
        assert staller.stdout.readline().strip() == "held"
    arguments = [str(RECORDS), str(max_bytes), str(backups), "1" if long_lines else "0"]
    children = [
        subprocess.Popen(
            [sys.executable, "-c", _CHILD, str(log), str(writer), *arguments, lock_wait, str(gate)],
            stderr=subprocess.PIPE,
        )
        for writer in range(WRITERS)
    ]
    try:
        deadline = time.monotonic() + 60
        while not all(Path(f"{gate}.ready{writer}").exists() for writer in range(WRITERS)):
            assert time.monotonic() < deadline, "writers did not start"
            assert all(child.poll() is None for child in children), "a writer died"
            time.sleep(0.01)
        gate.touch()
        for child in children:
            _, err = child.communicate(timeout=120)
            if child.returncode and may_skip:
                # Said once per process, whatever the number of records skipped.
                assert err.count(b"\n") == 1 and b"not written (lock_timeout)" in err, err
                skipped += child.returncode
                continue
            assert child.returncode == 0, err
            assert err == b""
        assert skipped <= may_skip, f"{skipped} records skipped"
        if staller is not None:
            out, _ = staller.communicate(timeout=60)
            before, after = (int(item) for item in out.split())
            return before, after
        return None
    finally:
        for process in [*children, *([staller] if staller else [])]:
            if process.poll() is None:
                process.kill()
                process.wait()


def _check(
    log: Path, *, long_lines: bool, max_bytes: int, complete: bool, may_miss: int = 0
) -> int:
    files = [item for item in log.parent.iterdir() if not item.name.endswith(".lock")]
    seen: dict[int, list[int]] = {}
    missing = 0
    for item in files:
        raw = item.read_bytes()
        assert raw.endswith(b"\n")
        if item.name != log.name:
            # A file is rotated only once it is full: a second, racing rotation would
            # move an almost empty file and push a full one out.
            assert item.stat().st_size > max_bytes - audit.MAX_LINE_BYTES, item.name
        for line in raw[:-1].split(b"\n"):
            assert 0 < len(line) < audit.MAX_LINE_BYTES  # no empty, glued or torn line
            record = json.loads(line)
            assert set(record) == set(audit.FIELDS)
            writer, seq = divmod(int(record["duration_ms"]), 100000)
            seen.setdefault(writer, []).append(seq)
            if long_lines:
                assert len(line) > audit.MAX_LINE_BYTES - 200
                assert "audit_truncated" in record["codes"]
            elif writer < WRITERS:
                assert record["codes"] == {"pii_email": 1}
    for writer in range(WRITERS):
        seqs = sorted(seen.get(writer, []))
        assert len(seqs) == len(set(seqs)), "a record was written twice"
        if complete:
            assert seqs == list(range(RECORDS)), "a record was lost"
        elif seqs:
            # Rotation drops whole old files, so a writer keeps an unbroken run to its end
            # (or nothing, when all its records were in files rotated out).
            missing += RECORDS - seqs[0] - len(seqs)
    assert missing <= may_miss, f"{missing} records were lost"
    assert any(seen.get(writer) for writer in range(WRITERS))
    return len(files)


@pytest.mark.parametrize(
    ("long_lines", "max_bytes"),
    [(False, 64 * 1024), (True, 256 * 1024), (True, 2**30)],
    ids=["short-lines-rotating", "4kb-lines-rotating", "4kb-lines"],
)
def test_concurrent_writers_never_tear_mix_or_lose_lines(
    tmp_path: Path, long_lines: bool, max_bytes: int
) -> None:
    log = tmp_path / "logs" / "audit.jsonl"
    _run_writers(log, max_bytes=max_bytes, long_lines=long_lines)
    files = _check(log, long_lines=long_lines, max_bytes=max_bytes, complete=True)
    if max_bytes < 2**30:
        assert files > 2  # rotation happened while every writer was appending
        for item in log.parent.iterdir():
            # A file grows past the limit by at most what was appended while it rotated.
            assert item.stat().st_size <= max_bytes + WRITERS * audit.MAX_LINE_BYTES
    else:
        assert files == 1


def test_few_backups_at_the_default_lock_wait_rotate_once_per_full_file(tmp_path: Path) -> None:
    log = tmp_path / "logs" / "audit.jsonl"
    _run_writers(log, max_bytes=16 * 1024, backups=2, lock_wait="default")
    files = _check(log, long_lines=False, max_bytes=16 * 1024, complete=False, may_miss=MAY_SKIP)
    assert files == 3


@pytest.mark.skipif(os.name != "posix", reason="flock; Windows skips a record instead")
def test_appends_go_on_while_a_lock_holder_stalls(tmp_path: Path) -> None:
    log = tmp_path / "logs" / "audit.jsonl"
    counts = _run_writers(log, max_bytes=64 * 1024, lock_wait="default", stall_s=1.0)
    assert counts is not None
    before, after = counts
    assert after > before  # writers timed out on the lock and appended without it
    _check(log, long_lines=False, max_bytes=64 * 1024, complete=True)
