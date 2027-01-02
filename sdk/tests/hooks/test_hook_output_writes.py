"""The hook's answer is written whole or the hook fails closed (WS1.4b review, S5).

With ``PYTHONUNBUFFERED=1`` stdout is a raw file, and on a non-blocking pipe a write can
take only part of the answer without raising: the hook wrote 64 KiB of a 917 KB redaction
and exited 0, so the host took truncated JSON as the decision. The answer now goes out
with ``os.write`` in a loop that waits for the pipe and gives up at the deadline; a short
write is never followed by exit 0.
"""

from __future__ import annotations

import json
import os
import random
import string
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from guardtrellis.cli import hook

fcntl = pytest.importorskip("fcntl", reason="POSIX pipes (O_NONBLOCK)")

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX pipes (O_NONBLOCK)")


def _nonblocking_pipe() -> tuple[int, int]:
    read, write = os.pipe()
    flags = fcntl.fcntl(write, fcntl.F_GETFL)
    fcntl.fcntl(write, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    return read, write


def _slow_reader(fd: int, out: list[bytes], stop_after: int | None = None) -> threading.Thread:
    def run() -> None:
        total = 0
        with os.fdopen(fd, "rb", buffering=0) as stream:
            while True:
                time.sleep(0.002)
                chunk = stream.read(4096)
                if not chunk:
                    return
                out.append(chunk)
                total += len(chunk)
                if stop_after is not None and total >= stop_after:
                    return  # closes the pipe: the writer gets EPIPE

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def test_a_slow_nonblocking_pipe_gets_every_byte():
    read, write = _nonblocking_pipe()
    got: list[bytes] = []
    reader = _slow_reader(read, got)
    data = b"x" * 900_000 + b"\n"
    try:
        assert hook._write_fd(write, data, time.monotonic() + 30) is True
    finally:
        os.close(write)
    reader.join(30)
    assert b"".join(got) == data


def test_a_pipe_nobody_reads_fails_at_the_deadline():
    read, write = _nonblocking_pipe()
    try:
        started = time.monotonic()
        assert hook._write_fd(write, b"y" * 1_000_000, started + 0.3) is False
        assert time.monotonic() - started < 5
    finally:
        os.close(write)
        os.close(read)


def test_a_closed_pipe_fails():
    read, write = _nonblocking_pipe()
    os.close(read)
    try:
        assert hook._write_fd(write, b"z" * 10, time.monotonic() + 1) is False
    finally:
        os.close(write)


def _token() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def _big_redaction() -> tuple[bytes, str]:
    token = _token()
    stdout = ("line of ordinary output\n" * 37_000) + f"TOKEN={token}\n"
    event = {
        "session_id": "s",
        "transcript_path": "/t",
        "cwd": "/tmp",
        "permission_mode": "default",
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "cat big.log"},
        "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False},
        "tool_use_id": "t",
    }
    return json.dumps(event).encode(), token


@pytest.mark.parametrize("unbuffered", [True, False], ids=["PYTHONUNBUFFERED", "buffered"])
def test_a_large_answer_reaches_a_slow_nonblocking_reader_whole(env, tmp_path, unbuffered):
    data, token = _big_redaction()
    read, write = _nonblocking_pipe()
    child_env = dict(env)
    child_env.pop("PYTHONUNBUFFERED", None)
    if unbuffered:
        child_env["PYTHONUNBUFFERED"] = "1"
    got: list[bytes] = []
    reader = _slow_reader(read, got)
    proc = subprocess.Popen(
        [sys.executable, "-m", "guardtrellis", "hook", "claude-code", "--protocol", "1"],
        stdin=subprocess.PIPE,
        stdout=write,
        stderr=subprocess.PIPE,
        env=child_env,
        cwd=tmp_path,
    )
    os.close(write)
    _, err = proc.communicate(data, timeout=120)
    reader.join(60)
    out = b"".join(got)
    assert proc.returncode == 0, err
    answer: Any = json.loads(out)  # whole: it parses
    assert len(out) > 900_000 and out.endswith(b"}\n")
    assert token not in out.decode()
    assert "updatedToolOutput" in answer["hookSpecificOutput"]


@pytest.mark.parametrize("unbuffered", [True, False], ids=["PYTHONUNBUFFERED", "buffered"])
def test_a_reader_that_stops_early_never_gets_exit_0(env, tmp_path, unbuffered):
    data, _ = _big_redaction()
    read, write = _nonblocking_pipe()
    child_env = dict(env)
    child_env.pop("PYTHONUNBUFFERED", None)
    if unbuffered:
        child_env["PYTHONUNBUFFERED"] = "1"
    got: list[bytes] = []
    reader = _slow_reader(read, got, stop_after=70_000)
    proc = subprocess.Popen(
        [sys.executable, "-m", "guardtrellis", "hook", "claude-code", "--protocol", "1"],
        stdin=subprocess.PIPE,
        stdout=write,
        stderr=subprocess.PIPE,
        env=child_env,
        cwd=tmp_path,
    )
    os.close(write)
    _, err = proc.communicate(data, timeout=120)
    reader.join(60)
    assert proc.returncode == 2, err
    assert b"output_io_error" in err


def test_when_the_deadline_answers_the_main_thread_exits_with_its_status(capfd, monkeypatch):
    """Review nit 4: the main thread waits for the deadline's answer and audit, then ends
    the process with the deadline's status, never a racing 2 over a replacing answer."""
    import guardtrellis.hooks.claude_code as claude_module

    audited: list[str] = []
    monkeypatch.setattr(hook._Run, "audit", lambda self, d, outcome, a: audited.append(outcome))
    run = hook._Run(hook._parse(["claude-code", "--event", "PostToolUse"]))
    run.module = claude_module
    run.payload = json.loads(_big_redaction()[0])
    run.event = "PostToolUse"
    run.parsed = True
    exits: list[int] = []
    timer = hook._deadline(run, 0.0, exits.append)
    timer.join(10)
    written, _ = run.answer({"decision": "block", "reason": "late"})
    assert written is None
    assert run.unwritten(written) == exits[0] == 0
    assert audited == ["timeout"]
    answer = json.loads(capfd.readouterr().out)
    assert "updatedToolOutput" in answer["hookSpecificOutput"]


def test_fail_answers_even_when_the_audit_raises(capfd, monkeypatch):
    """Review B1 (4): the audit ran out of memory inside fail(), which then raised and the
    process exited 1, which Claude Code and Codex let through."""
    import guardtrellis.hooks.claude_code as claude_module
    from guardtrellis.cli import _audit

    def broken(*args: Any, **kwargs: Any) -> None:
        raise MemoryError

    monkeypatch.setattr(_audit, "record", broken)
    run = hook._Run(hook._parse(["claude-code", "--event", "PreToolUse"]))
    run.module = claude_module
    assert run.fail(hook._Failure("error")) == 2
    assert "deny" in capfd.readouterr().out


def test_main_answers_after_the_failure_is_released(monkeypatch):
    """Review B1 (4): fail() ran inside the except block, where the traceback still held
    whatever ran out of memory."""
    seen = []

    def boom(run: Any) -> int:
        raise MemoryError

    def fail(self: Any, failure: Any) -> int:
        seen.append(sys.exc_info()[0])
        return 2

    monkeypatch.setattr(hook, "_main", boom)
    monkeypatch.setattr(hook._Run, "fail", fail)
    assert hook.main(["claude-code"]) == 2
    assert seen == [None]


def test_a_hook_that_raises_after_answering_exits_2(env, tmp_path):
    """Review B1 (5): an exception out of main() ended the hook with exit 1."""
    script = (
        "import sys, guardtrellis.cli as cli\n"
        "def boom(args):\n"
        "    sys.stdout.write('{}\\n'); sys.stdout.flush(); raise MemoryError\n"
        "cli.main = boom\n"
        "sys.argv = ['guardtrellis', 'hook', 'claude-code', '--protocol', '1']\n"
        "cli.run()\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, env=env, cwd=tmp_path, timeout=60
    )
    assert done.returncode == 2, done.stderr.decode()[-300:]
