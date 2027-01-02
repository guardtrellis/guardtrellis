"""``guardtrellis.cli.run``, the process entry of ``python -m guardtrellis`` and the frozen
binary (WS1.4b): a hook process skips interpreter teardown once its answer is flushed;
every other command exits normally."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from guardtrellis import cli


class _Exit(BaseException):
    def __init__(self, how: str, status: int):
        super().__init__(how, status)
        self.how = how
        self.status = status


class _Stream:
    def __init__(self, events: list[str], name: str, fail: bool = False):
        self.events = events
        self.name = name
        self.fail = fail

    def flush(self) -> None:
        self.events.append(f"flush {self.name}")
        if self.fail:
            raise OSError("closed")


def _run(monkeypatch: pytest.MonkeyPatch, argv: list[str], status: int, fail: bool = False):
    events: list[str] = []

    def fast(code: int) -> None:
        events.append("_exit")
        raise _Exit("_exit", code)

    def normal(code: int) -> None:
        events.append("exit")
        raise _Exit("exit", code)

    monkeypatch.setattr(sys, "argv", ["guardtrellis", *argv])
    monkeypatch.setattr(cli, "main", lambda args: events.append(f"main {args}") or status)
    monkeypatch.setattr(os, "_exit", fast)
    monkeypatch.setattr(sys, "exit", normal)
    monkeypatch.setattr(sys, "stdout", _Stream(events, "stdout", fail))
    monkeypatch.setattr(sys, "stderr", _Stream(events, "stderr"))
    with pytest.raises(_Exit) as raised:
        cli.run()
    return raised.value, events


@pytest.mark.parametrize("status", [0, 2])
def test_a_hook_flushes_then_skips_teardown(monkeypatch, status):
    args = ["hook", "claude-code", "--protocol", "1"]
    exit_, events = _run(monkeypatch, args, status)
    assert (exit_.how, exit_.status) == ("_exit", status)
    assert events == [f"main {args}", "flush stdout", "flush stderr", "_exit"]


def test_a_failed_final_flush_keeps_the_hooks_status(monkeypatch):
    exit_, events = _run(monkeypatch, ["hook", "codex", "--protocol", "1"], 0, fail=True)
    assert (exit_.how, exit_.status) == ("_exit", 0)
    assert events[-1] == "_exit"


@pytest.mark.parametrize(
    "argv",
    [["version", "--json"], ["check", "--stdin"], ["install", "codex"], [], ["--help"]],
)
def test_every_other_command_exits_normally(monkeypatch, argv):
    exit_, events = _run(monkeypatch, argv, 3)
    assert (exit_.how, exit_.status) == ("exit", 3)
    assert "_exit" not in events


def test_python_dash_m_answers_a_hook_and_exits_with_its_status(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    env = {**os.environ, "HOME": str(home), "XDG_STATE_HOME": str(home / "state")}
    env.pop("PYTHONPATH", None)
    token = "ghp_" + "Zq7" * 12
    event = {
        "session_id": "s",
        "cwd": str(tmp_path),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "use " + token,
    }
    for payload, status in ((json.dumps(event).encode(), 0), (b"{not json", 2)):
        proc = subprocess.run(
            [sys.executable, "-m", "guardtrellis", "hook", "claude-code", "--protocol", "1"],
            input=payload,
            capture_output=True,
            env=env,
            cwd=tmp_path,
            timeout=60,
        )
        assert proc.returncode == status
        # One whole line, flushed before the process ended without teardown.
        assert proc.stdout.endswith(b"}\n") and proc.stdout.count(b"\n") == 1
        assert json.loads(proc.stdout)["decision"] == "block"
        assert token.encode() not in proc.stdout + proc.stderr
