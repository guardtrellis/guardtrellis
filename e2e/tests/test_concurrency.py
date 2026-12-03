"""Hook calls at once, and a hook killed as soon as it answers: one whole audit record per
call (docs/spec/hook-cli.md, "Audit record"). See harness/concurrency.py for what is judged."""

from __future__ import annotations

import sys

import pytest

from harness import concurrency

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the driver kills with SIGKILL and polls a pipe")


def _record(record, name: str, outcome) -> None:
    record(
        kind="concurrency",
        name=name,
        status="fail" if outcome.problems else "pass",
        outside_check=outcome.outside,
        note="; ".join(outcome.problems[:3] + outcome.notes[:2]),
    )


def test_parallel_hook_calls_each_leave_exactly_one_audit_record(binary, sandbox, need, canaries, record) -> None:
    need(*(f"hook:{h}" for h in ("claude-code", "codex", "copilot", "cursor")))
    made = concurrency.calls(sandbox, canaries, concurrency.PARALLEL, ("agent-default", "privacy"))
    ran = concurrency.run(binary.argv, sandbox, made, "parallel")
    outcome = concurrency.judge(made, ran, sandbox, "parallel")
    _record(record, f"{len(made)} parallel hook calls: one audit record each", outcome)
    assert outcome.problems == [], outcome.problems


def test_a_hook_killed_once_it_answers_keeps_its_audit_record(binary, sandbox, need, canaries, record) -> None:
    need(*(f"hook:{h}" for h in ("claude-code", "codex", "copilot", "cursor")))
    made = concurrency.calls(sandbox, canaries, concurrency.KILLED, ("secrets", "audit"))
    ran = concurrency.run(binary.argv, sandbox, made, "kill")
    outcome = concurrency.judge(made, ran, sandbox, "kill")
    _record(record, f"hooks killed as they answer ({outcome.killed} of {len(made)} killed): records kept", outcome)
    assert outcome.problems == [], outcome.problems
