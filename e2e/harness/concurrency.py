"""Concurrent and killed hook calls, and the audit records they leave (hook-cli.md, "Audit
record").

- **Parallel.** N hook calls run at once (``concurrent_host.py``, confined like any hook
  run: every call starts, then every event is written at once), each a different host
  event and policy, so its record can be told from the others' by ``host``, ``event`` and
  ``policy`` alone (a record holds no id that links it to a call; docs/privacy.md). Each
  call must leave exactly one record, whole: no torn or extra lines. hook-cli.md lets a
  call that waited more than 50 ms for the log's lock answer without its record, saying
  ``lock_timeout`` on stderr: such a call may have none, and the note says how many did.
- **Killed.** Each call is killed with SIGKILL while it answers (``concurrent_host.py`` says how):
  "The audit record is written before the answer, so a host that kills the hook after
  reading the answer does not lose it." A call killed that way must still have its record.

Every call carries a canary; none may appear on stdout or stderr, in the audit log, or in
anything written outside the sandbox (each run is confined where that is available).
"""

from __future__ import annotations

import base64
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import E2E_ROOT, confine, leaks, outside, payloads, scenario, spec
from .binary import Result, spawn
from .canaries import Canary, CanaryFactory
from .sandbox import Sandbox

DRIVER = E2E_ROOT / "harness" / "concurrent_host.py"
PARALLEL = 8
KILLED = 8


@dataclass
class Call:
    variant: payloads.Variant
    policy: str
    canary: Canary
    stdin: bytes = field(repr=False)

    @property
    def identity(self) -> tuple[str, str, str]:
        return (self.variant.host, self.variant.host_event, self.policy)


@dataclass
class Outcome:
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    outside: str = "confined"
    unchecked: list[str] = field(default_factory=list)
    killed: int = 0
    records: int = 0


def calls(sandbox: Sandbox, factory: CanaryFactory, count: int, policies: tuple[str, ...]) -> list[Call]:
    """``count`` calls, each a different (host, host event, policy): the events whose payload
    carries the text itself (no planted file), round the hosts, under each policy in turn."""
    queues: dict[str, list[tuple[payloads.Variant, str]]] = {}
    seen: set[tuple[str, str, str]] = set()
    for policy in policies:
        for variant in payloads.VARIANTS:
            key = (variant.host, variant.host_event, policy)
            if variant.surface.startswith("file read") or key in seen:
                continue
            seen.add(key)
            queues.setdefault(variant.host, []).append((variant, policy))
    chosen: list[tuple[payloads.Variant, str]] = []
    while len(chosen) < count and any(queues.values()):  # round the hosts
        for queue in queues.values():
            if queue and len(chosen) < count:
                chosen.append(queue.pop(0))
    assert len(chosen) == count, f"only {len(chosen)} distinct host events and policies"
    made = []
    for variant, policy in chosen:
        canary = factory.make("github_classic")
        event = payloads.build(variant, sandbox, canary.text)
        made.append(Call(variant, policy, canary, event.encode()))
    return made


def kill_calls(sandbox: Sandbox, factory: CanaryFactory) -> list[Call]:
    made = calls(sandbox, factory, KILLED, ("secrets", "audit"))
    if sys.platform == "darwin":
        # No /proc/PID/syscall here. A short response can fit in the pipe and
        # exit before poll wakes up. Add a distinct successful tool result with
        # enough benign context that the masked response cannot fit in the pipe.
        variant = next(v for v in payloads.VARIANTS if v.id == "claude-code/PostToolUse/Bash")
        canary = factory.make("github_classic")
        event = payloads.build(variant, sandbox, canary.text + " normal output" * 6000)
        made.append(Call(variant, "agent-default", canary, event.encode()))
    return made


def _argv(binary_argv: list[str], call: Call) -> list[str]:
    v = call.variant
    return [*binary_argv, "hook", v.host, "--protocol", "1", "--event", v.host_event, "--policy", call.policy]


@dataclass
class Run:
    result: Result
    report: list[dict[str, Any]]
    seen: outside.Observation
    written: list[Path]


def run(binary_argv: list[str], sandbox: Sandbox, made: list[Call], mode: str) -> Run:
    """Run the calls through the driver, confined, and see what they wrote."""
    confine.trust(DRIVER)
    request = {
        "mode": mode,
        "calls": [{"argv": _argv(binary_argv, c), "stdin": base64.b64encode(c.stdin).decode()} for c in made],
    }
    before = sandbox.files()
    session = outside.begin()
    result = spawn(
        [sys.executable, "-I", str(DRIVER)],
        env=sandbox.env(),
        cwd=sandbox.project,
        stdin=json.dumps(request).encode(),
        timeout=180,
        confine_to=sandbox.root,
    )
    seen = session.end([result])
    try:
        report = json.loads(result.stdout)["calls"]
    except (ValueError, KeyError, TypeError):
        report = []
    return Run(result, report if isinstance(report, list) else [], seen, sandbox.written(before))


def judge(made: list[Call], ran: Run, sandbox: Sandbox, mode: str) -> Outcome:
    outcome = Outcome()
    problems = outcome.problems
    result, report, seen = ran.result, ran.report, ran.seen
    if result.timed_out or result.returncode != 0 or len(report) != len(made):
        problems.append(f"the driver did not finish (exit {result.returncode}, {len(report)} of {len(made)} calls)")
        report = report + [{}] * (len(made) - len(report))
    seconds, lock_code = spec.audit_lock()
    outs: list[str] = []
    errs: list[str] = []
    late: set[tuple[str, str, str]] = set()
    for call, item in zip(made, report, strict=True):
        out = base64.b64decode(item.get("stdout", ""))
        err = base64.b64decode(item.get("stderr", ""))
        outs.append(out.decode("utf-8", errors="replace"))
        errs.append(err.decode("utf-8", errors="replace"))
        name = "/".join(call.identity)
        if lock_code in errs[-1]:
            late.add(call.identity)
        if mode == "kill":
            if item.get("killed"):
                outcome.killed += 1
            elif item.get("returncode") not in (0, 2):
                problems.append(f"{name}: exited {item.get('returncode')} before it could be killed")
        else:
            if item.get("returncode") not in (0, 2):
                problems.append(f"{name}: exited {item.get('returncode')}, expected 0 or 2")
            try:
                answer = json.loads(out)
            except ValueError:
                answer = None
            if not isinstance(answer, dict):
                problems.append(f"{name}: stdout is not one JSON object")
    if mode == "kill" and outcome.killed == 0:
        problems.append("no call was still running when its answer arrived: the kill proved nothing")
    records, unreadable = scenario.audit_records(sandbox)
    if unreadable:
        problems.append(unreadable)
    torn = [index for index, r in enumerate(records) if not isinstance(r, dict)]
    if torn:
        problems.append(f"{len(torn)} audit line(s) are not whole JSON objects (torn or interleaved writes)")
    outcome.records = len(records) - len(torn)
    wanted = {c.identity for c in made}
    counts: dict[tuple[str, str, str], int] = {}
    for r in records:
        if isinstance(r, dict):
            key = (str(r.get("host")), str(r.get("event")), str(r.get("policy")))
            counts[key] = counts.get(key, 0) + 1
    for call, item in zip(made, report, strict=True):
        n = counts.get(call.identity, 0)
        name = "/".join(call.identity)
        if n > 1:
            problems.append(f"{name}: {n} audit records, expected exactly one")
        elif n == 0 and call.identity in late and mode == "parallel":
            outcome.notes.append(f"{name}: no record, {lock_code} on stderr (waited over {seconds * 1000:.0f} ms)")
        elif n == 0:
            killed = " although it was killed only after it answered" if item.get("killed") else ""
            problems.append(f"{name}: no audit record{killed}")
    extra = sorted(k for k in counts if k not in wanted)
    if extra:
        problems.append(f"{len(extra)} audit record(s) for calls nobody made")
    if late:
        outcome.notes.append(f"{len(late)} of {len(made)} calls waited past the lock ({lock_code})")

    problems += seen.problems()

    def search_all() -> tuple[list[Any], list[str]]:
        found: list[Any] = []
        for call, out, err in zip(made, outs, errs, strict=True):
            found += leaks.search(call.canary, f"{'/'.join(call.identity)} stdout", [out])
            found += leaks.search(call.canary, f"{'/'.join(call.identity)} stderr", [err])
            for path in ran.written:
                where = f"file {path.relative_to(sandbox.root)} under the sandbox"
                found += leaks.search(call.canary, where, sandbox.read_texts([path]))
            found += leaks.search(call.canary, "names written under the sandbox", sandbox.name_texts(ran.written))
            for write in seen.writes:
                where = f"{write.describe()} (outside the sandbox)"
                found += leaks.search(call.canary, where, outside.read_texts([write]))
                found += leaks.search(call.canary, f"the name of {write.describe()}", write.names)
        return found, sandbox.unsearched

    found_and_unsearched, incomplete = leaks.isolated(search_all)
    found, unsearched = found_and_unsearched if found_and_unsearched is not None else ([], [])
    sandbox.unsearched[:] = list(unsearched) + [f"the leak search: {reason}" for reason in incomplete]
    problems += [f"leak: {line}" for line in leaks.summary(found)]
    if sandbox.filled():
        problems.append(f"the sandbox filled up ({sandbox.size_mib} MiB at most): writes in it were cut short")
    outcome.unchecked = seen.unchecked + [f"not searched: {u}" for u in sandbox.unsearched]
    outcome.outside = "unchecked" if outcome.unchecked else seen.mode
    if outcome.unchecked and confine.required():
        problems.append(
            "the outside-write check is incomplete where confinement is required: " + "; ".join(outcome.unchecked)
        )
    return outcome
