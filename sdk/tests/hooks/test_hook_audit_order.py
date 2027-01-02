"""The audit record is written before the answer (WS2 review 2, integrator decision): a host
that kills the hook once it has read the answer keeps every record. The audit never holds
the answer back for long: if the log's lock is not had within AUDIT_LOCK_WAIT_SECONDS, the
answer goes out without the record and stderr says so."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from hookutil import audit_log, hook_args

from guardtrellis import audit
from guardtrellis.audit import _store
from guardtrellis.cli import _audit, hook

POSIX = os.name == "posix"


def _payload(cwd: Path) -> dict[str, Any]:
    return {
        "session_id": "s",
        "transcript_path": str(cwd / "t.jsonl"),
        "cwd": str(cwd),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls -la"},
    }


def _log(env: dict[str, str]) -> Path:
    return audit_log(env)


def test_the_record_is_on_disk_when_the_answer_is_written(
    inprocess, isolate, tmp_path, monkeypatch
):
    seen: list[int] = []
    real = hook._write_answer

    def write(data: bytes, deadline: float) -> bool:
        seen.append(len(audit.last_records(10, path=_log(isolate))))
        return real(data, deadline)

    monkeypatch.setattr(hook, "_write_answer", write)
    status, streams = inprocess("claude-code", _payload(tmp_path), event="PreToolUse")
    assert status == 0 and streams.output() == {}
    assert seen == [1]


def test_a_failed_event_is_recorded_before_its_answer_too(inprocess, isolate, monkeypatch):
    seen: list[int] = []
    real = hook._write_answer

    def write(data: bytes, deadline: float) -> bool:
        seen.append(len(audit.last_records(10, path=_log(isolate))))
        return real(data, deadline)

    monkeypatch.setattr(hook, "_write_answer", write)
    status, streams = inprocess("claude-code", b"not json", event="PreToolUse")
    assert status == 2 and seen == [1]
    assert audit.last_records(1, path=_log(isolate))[0].outcome != "ok"


@pytest.mark.skipif(not POSIX, reason="flock")
def test_a_held_lock_never_holds_the_answer_back(inprocess, isolate, tmp_path, monkeypatch):
    import fcntl

    log = _log(isolate)
    assert audit.record(None, host="claude-code", event="PreToolUse", policy="audit",
                        duration_ms=1, action="allow", path=log)  # fmt: skip
    monkeypatch.setattr(_store, "_warned", False)  # warn_once is per process
    timings: dict[str, float] = {}
    real_record = _audit.record

    def timed(*args: Any, **kwargs: Any) -> bool:
        started = time.monotonic()
        try:
            return real_record(*args, **kwargs)
        finally:
            timings["audit"] = time.monotonic() - started

    monkeypatch.setattr(_audit, "record", timed)
    holder = os.open(log.parent / "audit.jsonl.lock", os.O_RDWR)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)  # a stalled hook rotating the log
        status, streams = inprocess("claude-code", _payload(tmp_path), event="PreToolUse")
    finally:
        os.close(holder)
    assert status == 0 and streams.output() == {}
    assert timings["audit"] < hook.AUDIT_LOCK_WAIT_SECONDS + 0.25
    assert "audit record not written (lock_timeout)" in streams.stderr.getvalue().decode()
    assert len(audit.last_records(10, path=log)) == 1  # the answer went out without it


@pytest.mark.skipif(not POSIX, reason="SIGKILL")
def test_a_host_that_kills_the_hook_after_reading_the_answer_keeps_every_record(env, tmp_path):
    """The reviewer's probe: read the answer's line, then SIGKILL the hook at once. With the
    record written after the answer, about a third of the records were lost."""
    data = json.dumps(_payload(tmp_path)).encode()
    runs = 5
    for _ in range(runs):
        proc = subprocess.Popen(
            [sys.executable, "-m", "guardtrellis", *hook_args("claude-code", "PreToolUse")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=tmp_path,
        )
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(data)
        proc.stdin.close()
        line = proc.stdout.readline()
        proc.kill()
        proc.wait(60)
        proc.stdout.close()
        assert json.loads(line) == {}
    assert len(audit.last_records(100, path=_log(env))) == runs


# Python before 3.13 reads Windows' 15.6 ms tick for time.monotonic(), so no time passes
# between taking the deadline and reading the clock again; (t + 0.05) - t then rounds a
# hair above 0.05 (0.05000000000001137 on the Windows 3.11 runner). "coarse" holds the clock
# at such a t.
@pytest.mark.parametrize("clock", ["real", "coarse"])
def test_the_store_bounds_the_wait_and_needs_the_lock(
    isolate, tmp_path, monkeypatch, capsys, clock
):
    log = tmp_path / "logs" / "audit.jsonl"
    log.parent.mkdir()
    assert audit.record(None, host="claude-code", event="PreToolUse", policy="audit",
                        duration_ms=1, action="allow", path=log, lock_wait=0.05)  # fmt: skip
    waits: list[float | None] = []
    monkeypatch.setattr(_store, "_warned", False)

    def never(fd: int, exclusive: bool, deadline: float | None = None) -> bool:
        waits.append(None if deadline is None else deadline - time.monotonic())
        return False

    monkeypatch.setattr(_store, "_acquire", never)
    with monkeypatch.context() as frozen:
        if clock == "coarse":
            frozen.setattr(time, "monotonic", lambda: 3600.7)
        written = audit.record(None, host="claude-code", event="PreToolUse", policy="audit",
                               duration_ms=2, action="allow", path=log, lock_wait=0.05)  # fmt: skip
    assert not written
    assert waits and all(w is not None and w <= 0.05 + 1e-9 for w in waits)
    assert "lock_timeout" in capsys.readouterr().err
    assert len(audit.last_records(10, path=log)) == 1
    # Without a bound (doctor, the SDK): a POSIX append still goes ahead unlocked.
    if POSIX:
        assert audit.record(None, host="claude-code", event="PreToolUse", policy="audit",
                            duration_ms=3, action="allow", path=log)  # fmt: skip
        assert len(audit.last_records(10, path=log)) == 2


def _run() -> hook._Run:
    import guardtrellis.hooks.claude_code as claude_module

    run = hook._Run(hook._parse(["claude-code", "--event", "PreToolUse"]))
    run.module = claude_module
    return run


def test_the_deadline_answers_when_a_claimed_answer_never_goes_out(capfd, monkeypatch):
    """The main thread claimed the answer and then hung (in its audit, say): the deadline
    waits CLAIM_WAIT_SECONDS, then answers itself, failing closed."""
    monkeypatch.setattr(hook, "CLAIM_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(hook._Run, "audit", lambda self, d, outcome, a: None)
    run = _run()
    assert run.responder.claim()
    exits: list[int] = []
    timer = hook._deadline(run, 0.0, exits.append)
    timer.join(10)
    assert exits == [2]
    assert run.responder.send('{"late": true}') is None
    assert "ran out of time" in capfd.readouterr().out


def test_the_deadline_leaves_a_claimed_answer_that_goes_out(capfd, monkeypatch):
    monkeypatch.setattr(hook._Run, "audit", lambda self, d, outcome, a: None)
    run = _run()
    assert run.responder.claim()
    exits: list[int] = []
    timer = hook._deadline(run, 0.0, exits.append)
    time.sleep(0.1)  # the deadline has fired and waits for the claimed answer
    assert run.responder.send("{}") is True
    timer.join(10)
    assert exits == [] and capfd.readouterr().out == "{}\n"
