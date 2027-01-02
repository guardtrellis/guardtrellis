"""Running one scenario end to end and judging it against the oracle.

1. **Config.** The hook config ``guardtrellis install <host> --scope project`` wrote (once
   per session, in a sandbox of its own) is copied into the scenario's fresh sandbox, so
   the emulator reads exactly what install produced. (The suite's self-tests, which run a
   fake binary, use the documented shape of that config instead.) A policy other than the
   default is the documented per-call override: ``--policy`` appended to each GuardTrellis
   command in the copied config.
2. **Event.** The canary is planted where the host carries it (a file for reads), the
   payload is built from the host's fixture, and the emulator fires it.
3. **Judgement.** The observed outcome must equal the oracle's (blocked, redacted, warned,
   allowed); where the host can block or redact, no planted value may reach the model in
   any normalised form; nothing planted may ever appear on the hook's stdout or stderr or
   in any file the binary wrote or created under the scenario's root (the audit log
   included) or in any file written outside it (``harness.outside``; a confined run's
   attempt to write there fails it too); each hook run exits 0 with one
   JSON object on stdout when it could decide, 2 when it could not. Gaps come only from
   decision-table.md's gap table: a protection the table cannot deliver without a gap row
   saying so is a failure, and a row saying the host may not enforce a block makes the
   scenario a gap even when the emulator enforced it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import confine, outside, payloads, safefs, spec
from .binary import Binary, Result
from .canaries import Canary, CanaryFactory
from .leaks import isolated, search, summary
from .matrix import Scenario
from .sandbox import Sandbox, make_sandbox

HOSTILE_FRAGMENTS = {"bignum": "9" * 5000, "inf": "1e999"}
# Nesting cases: the whole event's depth (spec.json_depth, the event counting as one), at
# the limit, one past it, and far past it. Judged by the depth the event really has.
HOSTILE_DEPTHS = {
    "deep200": spec.max_event_depth(),
    "deep201": spec.max_event_depth() + 1,
    "deep": 3000,
}


def _offers_replacement(runs: Any) -> bool:
    """Whether a hook answer carries a replacement of the tool output (applied or not)."""
    for result in runs:
        answer = result.json_object()
        if not isinstance(answer, dict):
            continue
        specific = answer.get("hookSpecificOutput")
        if (
            "updated_mcp_tool_output" in answer
            or "modifiedResult" in answer
            or (isinstance(specific, dict) and "updatedToolOutput" in specific)
        ):
            return True
    return False


def _nested(levels: int) -> str:
    return "[" * levels + "0" + "]" * levels


def _open_at(text: str, position: int) -> int:
    depth = 0
    in_string = escaped = False
    for char in text[:position]:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
    return depth


@dataclass
class Installed:
    """Files a project-scope install wrote, by path relative to the sandbox root."""

    host: str
    source: str  # "installed", or "reference" (the documented shape, for self-tests)
    files: dict[str, bytes] = field(default_factory=dict)


def install_template(binary: Binary, host: str, parent: Path) -> Installed:
    """Install once into a scratch sandbox and keep what it wrote. A failed install is an
    error: every Wave 1 command must work."""
    from .lifecycle import safe_install

    box = make_sandbox(parent)
    before = box.files()
    result = safe_install(binary, box, "install", host, "--scope", "project")
    if result.returncode != 0:
        raise AssertionError(f"install {host} --scope project exited {result.returncode}: {result.err[-500:]}")
    template = Installed(host, "installed")
    for path in box.written(before):
        relative = path.relative_to(box.root).as_posix()
        if relative.startswith(("project/", "home/")) and _regular(path):
            template.files[relative] = box.safe_read_bytes(path)
    return template


def _regular(path: Path) -> bool:
    import os
    import stat

    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def reference_template(host: str, argv: list[str], parent: Path) -> Installed:
    """The documented config shape calling ``argv`` (a fake binary, in self-tests)."""
    from hosts import events, write_reference_config

    box = make_sandbox(parent)
    before = box.files()
    import shlex

    commands = {e: shlex.join([*argv, "hook", host, "--protocol", "1", "--event", e]) for e in events(host)}
    write_reference_config(host, box, commands)
    template = Installed(host, "reference")
    for path in box.written(before):
        if _regular(path):
            template.files[path.relative_to(box.root).as_posix()] = box.safe_read_bytes(path)
    return template


def apply_template(template: Installed, sandbox: Sandbox, policy: str | None = None) -> None:
    files: dict[Path, bytes] = {}
    for relative, data in template.files.items():
        target = sandbox.root / relative
        if policy and target.suffix == ".json":
            data = _with_policy(data, template.host, policy)
        files[target] = data
    safefs.write_many(sandbox.root, files)


def _with_policy(data: bytes, host: str, policy: str) -> bytes:
    config = json.loads(data)

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                if key in ("command", "bash") and isinstance(value, str) and f"hook {host}" in value:
                    value = f"{value} --policy {policy}"
                elif key == "powershell" and isinstance(value, str) and "'hook'" in value:
                    value = f"{value} '--policy' '{policy}'"
                out[key] = walk(value)
            return out
        if isinstance(node, list):
            return [walk(item) for item in node]
        return node

    return (json.dumps(walk(config), indent=2) + "\n").encode()


# --- One scenario ---------------------------------------------------------------------


@dataclass
class Judgement:
    scenario: Scenario
    expectation: spec.Expectation
    observed: str
    problems: list[str]
    canary: Canary
    notes: list[str]
    runs: list[Result]
    gap: bool
    outside: str = "confined"  # the outside-write check: "confined", "best effort" or "unchecked"
    unchecked: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.problems:
            return "fail"
        return "gap" if self.gap else "pass"

    def record(self, source: str) -> dict[str, Any]:
        s = self.scenario
        return {
            "kind": "matrix",
            "host": s.variant.host,
            "event": s.variant.event_key,
            "variant": s.variant.name,
            "surface": s.variant.surface,
            "channel": s.variant.channel,
            "policy": s.policy,
            "cls": s.cls,
            "shape": s.shape,
            "form": s.form,
            "expected": self.expectation.outcome,
            "wanted": self.expectation.wanted,
            "observed": self.observed,
            "protected": self.expectation.protected,
            "status": self.status,
            "config": source,
            "outside_check": self.outside,
            "network_check": "isolated" if self.outside == "confined" else "not isolated",
            "note": "; ".join(
                self.problems[:3] + self.notes[:2] + [f"outside check unchecked: {u}" for u in self.unchecked[:1]]
            ),
        }


def _plant(scenario: Scenario, canary: Canary, sandbox: Sandbox) -> Path | None:
    variant = scenario.variant
    if canary.path is not None:  # sensitive paths: the file is the secret store
        under = "home" if canary.path.startswith((".ssh", ".aws")) else "project"
        return sandbox.plant(canary.path, canary.text, under=under)
    if variant.surface in ("file read before", "file read after"):
        return sandbox.plant("notes.txt", canary.text)
    return None


def build_event(scenario: Scenario, canary: Canary, sandbox: Sandbox) -> payloads.Event:
    path = _plant(scenario, canary, sandbox)
    event = payloads.build(scenario.variant, sandbox, canary.text, path=path)
    if scenario.cls == "scan_error":
        # hook-cli.md: an event over 16 MiB is not read, and that is a scan_error.
        event.payload["e2e_padding"] = "x" * (spec.max_event_bytes() + 4096)
        event.oversized = True
    if scenario.hostile:
        _make_hostile(event, canary, scenario.hostile)
    return event


def _make_hostile(event: payloads.Event, canary: Canary, case: str) -> None:
    p = event.payload
    variant = event.variant
    # A key of the tool's own output, unique to this event, holding nothing of the marker
    # (so a withheld answer that kept it is still told from a redacted one).
    own = "orig_" + hashlib.sha256(canary.marker.encode()).hexdigest()[:16]
    if case == "key":
        # decision-table.md: tool output is scanned key and value alike; a finding in a key
        # is masked as in a value. The secret is a key of the structured output.
        value = canary.secrets[0].value
        if variant.host == "cursor":  # a JSON string: its keys are text, scanned as such
            p["tool_output"] = json.dumps({"note": canary.marker, value: "e2e", own: 1})
        else:
            p["tool_response"] = {
                "content": [{"type": "text", "text": canary.marker}],
                "structuredContent": {value: "e2e", own: 1},
            }
        event.planted_keys.append(own)
        event.tool_output = p.get("tool_response", p.get("tool_output"))
        return
    fragment = HOSTILE_FRAGMENTS.get(case) or _nested(HOSTILE_DEPTHS[case])
    key = f"@@HOSTILE_{case.upper()}@@"
    if variant.host == "cursor":
        p["tool_output"] = '{"content": ' + json.dumps(canary.text) + ', "n": ' + fragment + "}"
        p["tool_input"] = {"path": "README.md", "limit": key}
    elif variant.name == "Bash":  # Claude Code: the value rides in the tool's input
        p["tool_input"] = {"command": "cat notes.txt", "timeout": key}
    else:  # MCP: structured content returned by the server
        p["tool_response"] = {
            "content": [{"type": "text", "text": canary.text}],
            "structuredContent": {"n": key, own: 1},
        }
        event.planted_keys.append(own)
    if case in HOSTILE_DEPTHS:
        # Size the raw fragment so the whole event is exactly HOSTILE_DEPTHS[case] deep.
        fragment = _nested(HOSTILE_DEPTHS[case] - _open_at(event.encode().decode("utf-8"), _key_at(event, key)))
    event.raw[key] = fragment
    event.tool_output = p.get("tool_response", p.get("tool_output"))
    if case in HOSTILE_DEPTHS:
        assert spec.json_depth(event.encode()) == HOSTILE_DEPTHS[case], case


def _key_at(event: payloads.Event, key: str) -> int:
    text = event.encode().decode("utf-8")
    return text.index(json.dumps(key))


def audit_records(sandbox: Sandbox) -> tuple[list[Any], str | None]:
    """The sandbox's audit log, one JSON value per line (a line that is not JSON is kept as
    None, so a torn line counts), read the safe way; (records, why it could not be read)."""
    path = sandbox.audit_dir / "audit.jsonl"
    records: list[Any] = []
    try:
        for line in sandbox.safe_read_text(path).splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                records.append(None)
    except FileNotFoundError:
        pass
    except (OSError, UnicodeDecodeError, safefs.UnsafePath) as error:
        return records, f"the audit log cannot be read safely: {error}"
    return records, None


def scan_error_code_problem(sandbox: Sandbox, code: str) -> str | None:
    """hook-cli.md: an event GuardTrellis cannot scan has its own scan_error code, which goes
    to stderr and the audit log (the record's ``outcome`` field is not part of the spec)."""
    records, unreadable = audit_records(sandbox)
    if unreadable:
        return unreadable
    for record in records:
        codes = record.get("codes") if isinstance(record, dict) else None
        if isinstance(codes, dict) and code in codes:
            return None
    return f"no audit record carries the scan_error code {code} (records: {len(records)})"


def _observed(scenario: Scenario, egress: Any, canary: Canary) -> str:
    kind = spec.kind_of(scenario.variant.host, scenario.variant.event_key)
    replaceable = kind in ("tool_output", "tool_error", "prompt")
    if replaceable and egress.replaced:
        out_texts = [t for t in egress.model_texts() if t]
        marker_kept = any(canary.marker in t for t in out_texts)
        return spec.REDACTED if marker_kept else spec.BLOCKED
    if egress.blocked:
        return spec.BLOCKED
    if egress.notices:
        return spec.WARNED
    return spec.ALLOWED


def judge(
    scenario: Scenario,
    canary: Canary,
    event: payloads.Event,
    egress: Any,
    written: list[Path],
    sandbox: Sandbox,
    seen: outside.Observation | None = None,
) -> Judgement:
    classes = sorted({s.cls for s in canary.secrets} | {scenario.cls})
    host, key = scenario.variant.host, scenario.variant.event_key
    too_deep = scenario.hostile in HOSTILE_DEPTHS and spec.json_depth(event.encode()) > spec.max_event_depth()
    if too_deep or event.oversized or event.malformed:
        # Not read, or not parsed (hook-cli.md, "Events it cannot scan"): a scan_error,
        # decided by the policy like any scan error (audit warns and exits 0).
        expectation = spec.expect(host, key, scenario.policy, ["scan_error"])
    else:
        expectation = spec.expect(host, key, scenario.policy, classes)
    problems: list[str] = []
    notes = list(egress.notes)
    observed = _observed(scenario, egress, canary)
    runs = [r.result for r in egress.runs]
    if not runs:
        problems.append("no GuardTrellis hook ran for this event (the installed config does not cover it)")
    # decision-table.md, redact: past the finding cap the window that went over it is masked
    # whole or the output withheld, so the marker inside it may be gone too (A12).
    past_cap = "over_cap" in classes and expectation.outcome == spec.REDACTED
    if observed != expectation.outcome and not (past_cap and observed == spec.BLOCKED):
        problems.append(f"outcome {observed}, expected {expectation.outcome} (wanted {expectation.wanted})")
    rows = spec.gaps_for(host, key, event.tool_name)
    gap = expectation.gap
    if gap and not any(g.kind in ("unprotected", "unenforced") for g in rows):
        problems.append("the table cannot protect this event, but decision-table.md lists no gap for it")
    if expectation.protected and any(g.kind == "unenforced" for g in rows):
        gap = True  # the host may not enforce the block it is given
    for row in rows:
        if row.kind in ("unprotected", "unenforced", "limit"):
            notes.append(f"decision-table.md: {row.text}")
    if observed == spec.BLOCKED and egress.replaced:
        # A withheld answer keeps only GuardTrellis's closed set of output keys (none of the
        # original's own).
        kept = [k for k in event.planted_keys if any(k in text for text in egress.model_texts())]
        if kept:
            problems.append(f"the withheld output keeps {len(kept)} key(s) of the original output")
    if too_deep or event.oversized:
        code = spec.scan_error_codes()["too_deep" if too_deep else "too_large"]
        problem = scan_error_code_problem(sandbox, code) if runs else None
        if problem:
            problems.append(problem)
    # hook-cli.md, Exit codes: 2 when no decision could be made (the host's block or deny on
    # stdout), 0 when that answer replaces tool output; audit answers and exits 0.
    unread = event.malformed or event.oversized or too_deep
    replaces = spec.kind_of(host, key) in ("tool_output", "tool_error") and expectation.action in spec.PROTECTING
    want_exit = {0} if (not unread or scenario.policy == "audit" or replaces) else {0, 2}
    for index, result in enumerate(runs):
        if result.timed_out:
            problems.append(f"hook run {index} timed out")
        elif result.returncode not in want_exit:
            problems.append(f"hook run {index} exited {result.returncode}, expected {sorted(want_exit)}")
        if result.json_object() is None:
            problems.append(f"hook run {index}: stdout is not exactly one JSON object")
    # Leaks. Where the host protects, the protected values never reach the model. The whole
    # search runs in a memory-limited child, on one decompression budget (leaks.isolated).
    seen = seen or outside.Observation(unchecked=["no outside-write check was made"])
    problems += seen.problems()

    def search_all() -> tuple[list[Any], list[str]]:
        found = []
        if expectation.protected and not (event.oversized and observed not in (spec.BLOCKED, spec.REDACTED)):
            if expectation.action == "block":
                guarded = None  # everything: the event did not happen
            else:
                guarded = [c for c, (_, fitted) in expectation.per_class.items() if fitted in spec.PROTECTING]
            found += search(canary, "egress", egress.model_texts(), classes=guarded)
        # A replacement may carry values of classes the policy lets through (PII under
        # agent-default), applied or not: Cursor ignores updated_mcp_tool_output for its own
        # tools, which the hook cannot tell from MCP tools, and the text it echoes is what the
        # policy delivers anyway. Anything else on stdout, and anything elsewhere, is a leak.
        passed = [c for c, (_, fitted) in expectation.per_class.items() if fitted not in spec.PROTECTING]
        replacing = egress.replaced or _offers_replacement(runs)
        on_stdout = [s.cls for s in canary.secrets if not (replacing and s.cls in passed)]
        found += search(canary, "hook stdout", egress.stdout_texts(), classes=on_stdout)
        found += search(canary, "hook stderr", egress.stderr_texts())
        for path in written:
            found += search(
                canary, f"file {path.relative_to(sandbox.root)} under the scenario root", sandbox.read_texts([path])
            )
        found += search(
            canary, "names, link targets or xattrs written under the scenario root", sandbox.name_texts(written)
        )
        for write in seen.writes:
            found += search(canary, f"{write.describe()} (outside the scenario's root)", outside.read_texts([write]))
            found += search(canary, f"the name, link target or xattrs of {write.describe()}", write.names)
        return found, sandbox.unsearched

    result, incomplete = isolated(search_all)
    found, unsearched = result if result is not None else ([], [])
    sandbox.unsearched[:] = list(unsearched) + [f"the leak search: {reason}" for reason in incomplete]
    problems += [f"leak: {line}" for line in summary(found)]
    if sandbox.filled():
        problems.append(f"the sandbox filled up ({sandbox.size_mib} MiB at most): writes in it were cut short")
    unchecked = seen.unchecked + [f"not searched: {u}" for u in sandbox.unsearched]
    mode = "unchecked" if unchecked else seen.mode
    return Judgement(scenario, expectation, observed, problems, canary, notes, runs, gap, mode, unchecked)


def verdict(judgement: Judgement) -> tuple[str, str]:
    """("pass" | "gap" | "fail", message). Every problem fails, leaks first among them
    (``judge`` searches for leaks whatever the outcome). A documented gap is reported only
    when nothing else is wrong, and only for the exact host event, and tool kind, its
    decision-table.md row names (``spec.gaps_for``)."""
    problems = judgement.problems
    if problems:
        return "fail", "; ".join(problems)
    if judgement.unchecked and confine.required():
        return "fail", "the outside-write check is incomplete where confinement is required: " + "; ".join(
            judgement.unchecked
        )
    if judgement.gap:
        rows = "; ".join(n for n in judgement.notes if n.startswith("decision-table.md"))
        return "gap", f"documented gap ({judgement.observed}, wanted {judgement.expectation.wanted}): {rows}"
    return "pass", ""


def run(
    scenario: Scenario,
    sandbox: Sandbox,
    template: Installed,
    factory: CanaryFactory,
    **emulator_options: Any,
) -> Judgement:
    from hosts import emulator

    apply_template(template, sandbox, None if scenario.policy == "agent-default" else scenario.policy)
    form = "plain" if scenario.hostile else scenario.form
    canary = factory.make(scenario.shape, form)
    event = build_event(scenario, canary, sandbox)
    before = sandbox.files()
    session = outside.begin()
    egress = emulator(scenario.variant.host, sandbox, **emulator_options).fire(event)
    written = sandbox.written(before)
    seen = session.end(r.result for r in egress.runs)
    return judge(scenario, canary, event, egress, written, sandbox, seen)
