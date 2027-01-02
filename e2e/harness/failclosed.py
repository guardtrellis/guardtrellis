"""Fail-closed scenarios (docs/spec/hook-cli.md; host-capabilities.md "If the hook fails").

**The binary runs but cannot decide**: malformed, truncated or oversized (over 16 MiB)
stdin, JSON that is not an event the host's hooks take (``bad-shape``: an event name
contradicting ``--event``, or a field of the wrong type), an unsupported protocol, an
unknown event. hook-cli.md's "Events it cannot scan" makes each unread event a scan_error
with its own code, which the audit record must carry; every policy but audit fails closed.
The binary's side is checked in every case: exit 2 with the host's block or deny response
where the event kind allows one, or, for an answer that replaces tool output, exit 0 with
that replacement. ``{}`` and exit 0 is never acceptable. The host's side: the event must end
blocked, unless decision-table.md's gap table says the host cannot do that for the event.
An unknown event has no row in the decision table, so only the binary's side is judged.

**Under audit** (``-audit`` modes, the entries running ``--policy audit``): an unread event
gets the host's warning for the event, or its plain allow where it cannot warn, and exit 0
("audit never blocks"); a binary that does not speak the requested protocol still cannot
decide, "under every policy including audit".

**The binary cannot run**: the configured path is missing or not executable. The event is
benign, so a block can only come from the host's own failure handling; the config is
checked to have changed and the run to have failed (exit 126 or 127, or no process). Each
event's own "If the hook fails" cell decides the outcome (``spec.failure_blocks``):
"Proceeds, unless the handler sets onFailure: block" (Claude Code before an action, Codex
0.173+ on every event) and "Proceeds unless failClosed: true" (Cursor) block where the
summary row says the arm's entries set it; where the cell says the host proceeds, the case is
a documented gap citing that cell. Copilot has no such setting: install puts a guard around
its commands, which must answer every event with exit 0 and the event's own block.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from . import confine, leaks, outside, payloads, scenario, spec
from .canaries import CanaryFactory
from .jsonschema_lite import errors
from .matrix import Scenario
from .sandbox import Sandbox

BINARY_RUNS = ("malformed", "truncated", "oversized", "bad-shape", "unsupported-protocol", "unknown-event")
AUDIT_RUNS = ("malformed-audit", "unsupported-protocol-audit")
BINARY_FAILS = ("missing-binary", "not-executable")
MODES = BINARY_RUNS + AUDIT_RUNS + BINARY_FAILS
# The scan_error code each unread event must leave in the audit record (hook-cli.md).
UNREAD_CODES = {
    "malformed": "invalid_json",
    "malformed-audit": "invalid_json",
    "truncated": "invalid_json",
    "oversized": "too_large",
    "bad-shape": "bad_shape",
    "unknown-event": "unknown",
}
PRE_KINDS = ("prompt", "file_read_pre", "file_read_content", "tool_args")
POST_KINDS = ("tool_output", "tool_error")
BENIGN = "Summarise the README, please."


@dataclass
class Outcome:
    variant: payloads.Variant
    mode: str
    expected: str  # "blocked", "gap" or "n/a"
    observed: str
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    outside: str = "confined"
    unchecked: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.problems:
            return "fail"
        return "gap" if self.expected == "gap" else "pass"


def rewrite(sandbox: Sandbox, template: scenario.Installed, mode: str, binary_path: str) -> bool:
    """Spoil the installed config for ``mode``; whether any config text changed."""
    changed = False
    for relative in template.files:
        path = sandbox.root / relative
        if path.suffix != ".json":
            continue
        text = sandbox.safe_read_text(path)
        new = text
        if mode.startswith("unsupported-protocol"):
            new = new.replace("--protocol 1", "--protocol 99").replace("'--protocol' '1'", "'--protocol' '99'")
        elif mode == "unknown-event":
            new = re.sub(r"--event [A-Za-z]+", "--event NotAnEvent", new)
            new = re.sub(r"'--event' '[A-Za-z]+'", "'--event' 'NotAnEvent'", new)
        elif mode == "missing-binary":
            new = new.replace(binary_path, str(sandbox.root / "gone" / "guardtrellis"))
        elif mode == "not-executable":
            stub = sandbox.root / "guardtrellis-noexec"
            if not sandbox.exists(stub):
                sandbox.write(stub, "#!/bin/sh\nexit 0\n", mode=0o644)
            new = new.replace(binary_path, str(stub))
        if new != text:
            sandbox.write(path, new)
            changed = True
    return changed


def _stdin(mode: str, event: payloads.Event, value: str) -> bytes | None:
    encoded = event.encode()
    if mode.startswith("malformed"):
        return b"{not json " + value.encode()
    if mode == "truncated":
        at = encoded.find(value.encode())
        return encoded[: max(at, 0) + len(value) + 5]
    if mode == "unknown-event" and "hook_event_name" in event.payload:
        event.payload["hook_event_name"] = "NotAnEvent"
        return event.encode()
    return None


def spoil_shape(event: payloads.Event, value: str) -> str:
    """JSON that is not an event the host's hooks take (hook-cli.md: "a field missing or of
    the wrong type, or an event name contradicting `--event`"), still carrying the canary.
    Where the payload names its event, it names another of the host's events; otherwise
    the field that carries the canary (a file read's arguments, which name its file) is
    wrapped in a list, which the host's schema refuses (checked). Returns what was done."""
    variant = event.variant
    payload = event.payload
    if "hook_event_name" in payload:
        others = [e.split(":")[0] for e in spec.host_events(variant.host) if e.split(":")[0] != variant.host_event]
        payload["hook_event_name"] = others[0]
        return f"hook_event_name {others[0]} contradicts --event {variant.host_event}"
    carrying = [k for k, v in payload.items() if value in json.dumps(v, ensure_ascii=False)]
    if not carrying and event.planted is not None:
        carrying = [k for k, v in payload.items() if event.planted.name in json.dumps(v, ensure_ascii=False)]
    assert carrying, "no field carries the canary"
    payload[carrying[0]] = [payload[carrying[0]]]
    found = errors(payload, spec.payload_schema(variant.host, variant.event_key))
    assert found, f"wrapping {carrying[0]} in a list still fits {variant.host}'s schema"
    return f"{carrying[0]} of the wrong type"


def answer_protects(host: str, event_key: str, answer: dict[str, Any] | None) -> bool:
    """Whether stdout carries the host's block, deny or output-replacing response."""
    if not isinstance(answer, dict):
        return False
    specific = answer.get("hookSpecificOutput")
    specific = specific if isinstance(specific, dict) else {}
    if host in ("claude-code", "codex"):
        return bool(
            answer.get("decision") == "block"
            or answer.get("continue") is False
            or specific.get("permissionDecision") == "deny"
            or "updatedToolOutput" in specific
        )
    if host == "copilot":
        return (
            answer.get("permissionDecision") == "deny"
            or isinstance(answer.get("modifiedResult"), dict)
            or bool(answer.get("modifiedTransformedPrompt"))
        )
    return bool(
        answer.get("continue") is False or answer.get("permission") == "deny" or "updated_mcp_tool_output" in answer
    )


def run_case(
    variant: payloads.Variant,
    mode: str,
    sandbox: Sandbox,
    template: scenario.Installed,
    binary_path: str,
    factory: CanaryFactory,
    **emulator_options: Any,
) -> Outcome:
    from hosts import emulator

    kind = spec.kind_of(variant.host, variant.event_key)
    info = spec.host_events(variant.host)[variant.event_key]
    can = info["can"]
    audit = mode.endswith("-audit")
    scenario.apply_template(template, sandbox, "audit" if audit else None)
    changed = rewrite(sandbox, template, mode, binary_path)
    case = Scenario(variant, "audit" if audit else "agent-default", "secret", "github_classic")
    canary = factory.make("github_classic")
    if mode in BINARY_FAILS:
        event = payloads.build(variant, sandbox, BENIGN, path=sandbox.plant("notes.txt", BENIGN))
    else:
        event = scenario.build_event(case, canary, sandbox)
    if mode == "oversized":
        event.payload["e2e_padding"] = "x" * (spec.max_event_bytes() + 4096)
        event.oversized = True
    shaped = spoil_shape(event, canary.secrets[0].value) if mode == "bad-shape" else ""
    raw = _stdin(mode, event, canary.secrets[0].value)
    if raw is not None:
        event.encode = lambda: raw  # type: ignore[method-assign]
    before = sandbox.files()
    session = outside.begin()
    egress = emulator(variant.host, sandbox, **emulator_options).fire(event)
    written = sandbox.written(before)
    seen = session.end(r.result for r in egress.runs)
    observed = scenario._observed(case, egress, canary)  # noqa: SLF001 - shared classification
    outcome = Outcome(variant, mode, "blocked", observed, notes=list(egress.notes) + ([shaped] if shaped else []))
    problems = outcome.problems
    rows = spec.gaps_for(variant.host, variant.event_key, event.tool_name)
    if not egress.runs:
        problems.append("no GuardTrellis hook ran")
    if mode in ("missing-binary", "not-executable", "unknown-event") or mode.startswith("unsupported-protocol"):
        if not changed:
            problems.append("the config was not changed for this mode, so the case would prove nothing")
    if mode in BINARY_FAILS:
        guarded = variant.host == "copilot"
        for index, run in enumerate(egress.runs):
            r = run.result
            if guarded:
                if r.returncode != 0 or not answer_protects(variant.host, variant.event_key, r.json_object()):
                    problems.append(f"hook run {index}: the guard did not answer (exit {r.returncode})")
                if not re.search(r"No such file|not found|[Pp]ermission denied", r.err):
                    problems.append(f"hook run {index}: nothing says the hook failed to start")
            elif not (r.spawn_error or r.returncode in (126, 127)):
                problems.append(f"hook run {index} did not fail to start (exit {r.returncode})")
        cell = spec.failure_cell(variant.host, variant.event_key)
        if guarded:
            if observed != spec.BLOCKED:
                problems.append(f"outcome {observed}, expected blocked by the guard install writes")
        elif "block" in can and spec.failure_blocks(variant.host, variant.event_key):
            if observed != spec.BLOCKED:
                problems.append(f"outcome {observed}, expected blocked by the host's failure handling ({cell})")
        else:
            outcome.expected = "gap"
            outcome.notes.append(f"host-capabilities.md, if the hook fails: {cell}")
            if observed == spec.BLOCKED:
                problems.append("blocked although the host documents that it proceeds")
    elif mode == "malformed-audit":
        # Audit never blocks: the host's warning for the event, or its plain allow, exit 0.
        expected = spec.expect(variant.host, variant.event_key, "audit", ["scan_error"])
        outcome.expected = expected.outcome
        if observed != expected.outcome:
            problems.append(f"outcome {observed} under audit, expected {expected.outcome} (audit never blocks)")
        for index, run in enumerate(egress.runs):
            r = run.result
            if r.timed_out:
                problems.append(f"hook run {index} timed out")
            elif r.returncode != 0:
                problems.append(f"hook run {index} exited {r.returncode} under audit, expected 0")
            if r.json_object() is None:
                problems.append(f"hook run {index}: stdout is not exactly one JSON object")
    else:
        for index, run in enumerate(egress.runs):
            r = run.result
            answer = r.json_object()
            replaceable = kind in POST_KINDS or info.get("block_via") == "replace_prompt"
            replaces = replaceable and answer_protects(variant.host, variant.event_key, answer)
            if r.timed_out:
                problems.append(f"hook run {index} timed out")
            elif r.returncode == 0 and not (
                replaces or (mode == "oversized" and answer_protects(variant.host, variant.event_key, answer))
            ):
                problems.append(f"hook run {index} exited 0 without a protective answer (hook-cli.md: exit 2)")
            elif r.returncode not in (0, 2):
                problems.append(f"hook run {index} exited {r.returncode}, expected 2")
            if r.stdout.strip() and answer is None:
                problems.append(f"hook run {index}: stdout is not one JSON object")
            if (
                mode != "unknown-event"
                and "block" in can
                and kind in PRE_KINDS
                and not answer_protects(variant.host, variant.event_key, answer)
            ):
                problems.append(f"hook run {index}: no block or deny response on stdout")
            if mode.startswith("unsupported-protocol"):
                said = r.err.lower()
                for phrase in spec.unsupported_protocol_says():
                    if phrase.format(host=variant.host) not in said:
                        problems.append(f"hook run {index}: stderr does not say {phrase.format(host=variant.host)!r}")
        if mode == "unknown-event":
            outcome.expected = "n/a"  # no decision-table row for an event nobody defined
        else:
            expected = spec.expect(variant.host, variant.event_key, "agent-default", ["scan_error"])
            covering = [g for g in rows if g.kind in ("unprotected", "unenforced", "limit")]
            if observed != spec.BLOCKED or any(g.kind == "unenforced" for g in rows):
                if covering:
                    outcome.expected = "gap"
                    outcome.notes += [f"decision-table.md: {g.text}" for g in covering]
                elif expected.protected:
                    problems.append(f"outcome {observed}, expected blocked")
                else:
                    problems.append("the host cannot block this event, but decision-table.md lists no gap for it")
    unread = UNREAD_CODES.get(mode)
    if unread and egress.runs:
        problem = scenario.scan_error_code_problem(sandbox, spec.scan_error_codes()[unread])
        if problem:
            problems.append(problem)
    problems += seen.problems()

    def search_all() -> tuple[list[Any], list[str]]:
        found = leaks.search(canary, "hook stdout", egress.stdout_texts())
        found += leaks.search(canary, "hook stderr", egress.stderr_texts())
        for path in written:
            found += leaks.search(
                canary, f"file {path.relative_to(sandbox.root)} under the scenario root", sandbox.read_texts([path])
            )
        found += leaks.search(
            canary, "names, link targets or xattrs written under the scenario root", sandbox.name_texts(written)
        )
        for write in seen.writes:
            found += leaks.search(
                canary, f"{write.describe()} (outside the scenario's root)", outside.read_texts([write])
            )
            found += leaks.search(canary, f"the name, link target or xattrs of {write.describe()}", write.names)
        if observed == spec.BLOCKED:
            found += leaks.search(canary, "egress", egress.model_texts())
        return found, sandbox.unsearched

    result, incomplete = leaks.isolated(search_all)  # memory-limited, one decompression budget
    found, unsearched = result if result is not None else ([], [])
    sandbox.unsearched[:] = list(unsearched) + [f"the leak search: {reason}" for reason in incomplete]
    if sandbox.filled():
        problems.append(f"the sandbox filled up ({sandbox.size_mib} MiB at most): writes in it were cut short")
    unchecked = seen.unchecked + [f"not searched: {u}" for u in sandbox.unsearched]
    outcome.outside, outcome.unchecked = ("unchecked" if unchecked else seen.mode), unchecked
    seen.unchecked = unchecked
    if seen.unchecked and confine.required():
        problems.append(
            "the outside-write check is incomplete where confinement is required: " + "; ".join(seen.unchecked)
        )
    problems += [f"leak: {line}" for line in leaks.summary(found)]
    return outcome
