"""Many hook processes append to one audit log at once (WS1.7): no torn or mixed lines."""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from guardtrellis import audit

WRITERS = 6
RECORDS = 200

_CHILD = textwrap.dedent(
    """
    import sys, time
    from pathlib import Path
    from guardtrellis import audit
    from guardtrellis.audit import _record, _store
    from guardtrellis.models import Decision, DecisionAction, Finding

    # Measure the locking protocol, not how long a loaded machine deschedules a writer.
    _store.LOCK_WAIT_S = 30.0
    log, writer, records, max_bytes, long_lines, gate = sys.argv[1:]
    writer, records, max_bytes = int(writer), int(records), int(max_bytes)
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
            duration_ms=writer * 100000 + seq, path=Path(log), max_bytes=max_bytes, backups=100,
        )
    sys.exit(min(failed, 100))
    """
)


def _run_writers(log: Path, *, max_bytes: int, long_lines: bool) -> None:
    gate = log.parent.parent / "go"
    log.parent.parent.mkdir(parents=True, exist_ok=True)
    children = [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                _CHILD,
                str(log),
                str(writer),
                str(RECORDS),
                str(max_bytes),
                "1" if long_lines else "0",
                str(gate),
            ],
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
            assert child.returncode == 0, err
            assert err == b""
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.wait()


def _check(log: Path, *, long_lines: bool) -> int:
    files = [item for item in log.parent.iterdir() if not item.name.endswith(".lock")]
    seen: set[tuple[int, int]] = set()
    for item in files:
        raw = item.read_bytes()
        assert raw.endswith(b"\n")
        for line in raw[:-1].split(b"\n"):
            assert 0 < len(line) < audit.MAX_LINE_BYTES  # no empty, glued or torn line
            record = json.loads(line)
            assert set(record) == set(audit.FIELDS)
            writer, seq = divmod(int(record["duration_ms"]), 100000)
            assert (writer, seq) not in seen
            seen.add((writer, seq))
            if long_lines:
                assert len(line) > audit.MAX_LINE_BYTES - 200
                assert "audit_truncated" in record["codes"]
            else:
                assert record["codes"] == {"pii_email": 1}
    assert seen == {(writer, seq) for writer in range(WRITERS) for seq in range(RECORDS)}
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
    files = _check(log, long_lines=long_lines)
    if max_bytes < 2**30:
        assert files > 2  # rotation happened while every writer was appending
        for item in log.parent.iterdir():
            # A file grows past the limit by at most what was appended while it rotated.
            assert item.stat().st_size <= max_bytes + WRITERS * audit.MAX_LINE_BYTES
    else:
        assert files == 1
