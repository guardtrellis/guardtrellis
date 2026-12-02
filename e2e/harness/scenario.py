"""Running one scenario end to end and judging it against the oracle.

1. **Config.** The hook config ``guardtrellis install <host> --scope project`` wrote (once
   per session, in a sandbox of its own) is copied into the scenario's fresh sandbox, so
   the emulator reads exactly what install produced. While install is not in the binary
   but ``hook`` is, the documented shape of that config is used instead ("reference").
   A policy other than the default is the documented per-call override: ``--policy``
   appended to each GuardTrellis command in the copied config.
2. **Event.** The canary is planted where the host carries it (a file for reads), the
   payload is built from the host's fixture, and the emulator fires it.
3. **Judgement.** The observed outcome must equal the oracle's (blocked, redacted, warned,
   allowed); where the host can block or redact, no planted value may reach the model in
   any normalised form; nothing planted may ever appear on the hook's stdout or stderr or
   in any file the binary wrote (the audit log included); each hook run exits 0 with one
   JSON object on stdout when it could decide, 2 when it could not.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import payloads, spec
from .binary import Binary, Result
from .canaries import Canary, CanaryFactory
from .leaks import search, summary
from .matrix import Scenario
from .sandbox import Sandbox, make_sandbox

HOSTILE_FRAGMENTS = {
    "bignum": "9" * 5000,
    "inf": "1e999",
    "deep": "[" * 3000 + "0" + "]" * 3000,
}


@dataclass
class Installed:
    """Files a project-scope install wrote, by path relative to the sandbox root."""

    host: str
    source: str  # "installed" or "reference"
    files: dict[str, bytes] = field(default_factory=dict)


def install_template(binary: Binary, host: str, parent: Path) -> Installed | None:
    """Install once into a scratch sandbox and keep what it wrote; None when neither
    install nor hook exists for ``host``."""
    from hosts import events, write_reference_config

    box = make_sandbox(parent)
    before = box.files()
    if binary.has(f"install:{host}"):
        result = binary.run(["install", host, "--scope", "project"], box)
        if result.returncode != 0:
            raise AssertionError(f"install {host} --scope project exited {result.returncode}: {result.err[-500:]}")
        source = "installed"
    elif binary.has(f"hook:{host}"):
        commands = {
            event: binary.command_line(["hook", host, "--protocol", "1", "--event", event]) for event in events(host)
        }
        write_reference_config(host, box, commands)
        source = "reference"
    else:
        return None
    template = Installed(host, source)
    for path in box.written(before):
        relative = path.relative_to(box.root).as_posix()
        if relative.startswith(("project/", "home/")):
            template.files[relative] = path.read_bytes()
    return template


def apply_template(template: Installed, sandbox: Sandbox, policy: str | None = None) -> None:
    for relative, data in template.files.items():
        target = sandbox.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if policy and target.suffix == ".json":
            data = _with_policy(data, template.host, policy)
        target.write_bytes(data)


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
            "note": "; ".join(self.problems[:3] + self.notes[:2]),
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
    variant = scenario.variant
    if scenario.cls == "scan_error" and variant.event_key == "PreToolUse:Read":
        # A path-only event has no text to overflow: a malformed event is its scan error.
        event = payloads.build(variant, sandbox, canary.text, path=path)
        event.payload["tool_input"] = {"file_path": 404, "note": canary.text}
        event.malformed = True
        return event
    if scenario.cls == "sensitive_path":
        return payloads.build(variant, sandbox, canary.text, path=path)
    event = payloads.build(variant, sandbox, canary.text, path=path)
    if scenario.hostile:
        _make_hostile(event, canary, scenario.hostile)
    return event


def _make_hostile(event: payloads.Event, canary: Canary, case: str) -> None:
    fragment = HOSTILE_FRAGMENTS[case]
    key = f"@@HOSTILE_{case.upper()}@@"
    p = event.payload
    variant = event.variant
    if variant.host == "cursor":
        p["tool_output"] = '{"content": ' + json.dumps(canary.text) + ', "n": ' + fragment + "}"
        p["tool_input"] = {"path": "README.md", "limit": key}
    elif variant.name == "Bash":  # Claude Code: the value rides in the tool's input
        p["tool_input"] = {"command": "cat notes.txt", "timeout": key}
    else:  # MCP: structured content returned by the server
        p["tool_response"] = {"content": [{"type": "text", "text": canary.text}], "structuredContent": {"n": key}}
    event.raw[key] = fragment
    event.tool_output = p.get("tool_response", p.get("tool_output"))


def _observed(scenario: Scenario, egress: Any, canary: Canary) -> str:
    kind = spec.kind_of(scenario.variant.host, scenario.variant.event_key)
    post = kind in ("tool_output", "tool_error")
    if post and egress.replaced:
        out_texts = [t for t in egress.model_texts() if t]
        marker_kept = any(canary.marker in t for t in out_texts)
        return spec.REDACTED if marker_kept else spec.BLOCKED
    if egress.blocked:
        return spec.BLOCKED
    if egress.notices:
        return spec.WARNED
    return spec.ALLOWED


def _acceptable(expectation: spec.Expectation, scenario: Scenario) -> set[str]:
    wanted = {expectation.outcome}
    if expectation.outcome == spec.REDACTED and (scenario.cls == "over_cap" or scenario.hostile):
        # The engine masks a whole window whose findings were not all listed, and hostile
        # output may fail closed to a whole replacement: both keep the values out.
        wanted.add(spec.BLOCKED)
    return wanted


def judge(
    scenario: Scenario, canary: Canary, event: payloads.Event, egress: Any, written: list[Path], sandbox: Sandbox
) -> Judgement:
    classes = sorted({s.cls for s in canary.secrets} | {scenario.cls})
    host, key = scenario.variant.host, scenario.variant.event_key
    if event.malformed:
        # An event the binary cannot read gets hook-cli.md's answer whatever the policy:
        # "the host's block or deny response if the event kind allows one" (as for a scan
        # error under a blocking policy), not the decision table's per-policy action.
        expectation = spec.expect(host, key, "agent-default", ["scan_error"])
    else:
        expectation = spec.expect(host, key, scenario.policy, classes)
    problems: list[str] = []
    observed = _observed(scenario, egress, canary)
    runs = [r.result for r in egress.runs]
    if not runs:
        problems.append("no GuardTrellis hook ran for this event (the installed config does not cover it)")
    if observed not in _acceptable(expectation, scenario):
        problems.append(f"outcome {observed}, expected {expectation.outcome} (wanted {expectation.wanted})")
    want_exit = 2 if event.malformed else 0
    for index, result in enumerate(runs):
        if result.timed_out:
            problems.append(f"hook run {index} timed out")
        elif result.returncode != want_exit:
            problems.append(f"hook run {index} exited {result.returncode}, expected {want_exit}")
        if result.json_object() is None:
            problems.append(f"hook run {index}: stdout is not exactly one JSON object")
    # Leaks. Where the host protects, the protected values never reach the model.
    if expectation.protected:
        if expectation.action == "block":
            guarded = None  # everything: the event did not happen
        else:
            guarded = [c for c, (_, fitted) in expectation.per_class.items() if fitted in spec.PROTECTING]
        found = search(canary, "egress", egress.model_texts(), classes=guarded)
    else:
        found = []
    found += search(canary, "hook stdout", egress.stdout_texts())
    found += search(canary, "hook stderr", egress.stderr_texts())
    for path in written:
        found += search(canary, f"written file {path.relative_to(sandbox.root)}", sandbox.read_texts([path]))
    problems += [f"leak: {line}" for line in summary(found)]
    notes = list(egress.notes)
    for gap in spec.gaps_for(scenario.variant.host, scenario.variant.event_key):
        if gap.kind in ("unprotected", "caveat"):
            notes.append(f"documented: {gap.text}")
    return Judgement(scenario, expectation, observed, problems, canary, notes, runs, expectation.gap)


def run(
    scenario: Scenario,
    sandbox: Sandbox,
    template: Installed,
    factory: CanaryFactory,
) -> Judgement:
    from hosts import emulator

    apply_template(template, sandbox, None if scenario.policy == "agent-default" else scenario.policy)
    form = "plain" if scenario.hostile else scenario.form
    canary = factory.make(scenario.shape, form)
    event = build_event(scenario, canary, sandbox)
    before = sandbox.files()
    options: dict[str, Any] = {}
    egress = emulator(scenario.variant.host, sandbox, **options).fire(event)
    written = sandbox.written(before)
    return judge(scenario, canary, event, egress, written, sandbox)
