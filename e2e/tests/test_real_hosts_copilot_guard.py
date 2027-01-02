"""Copilot CLI with a hook that breaks (``python e2e/run.py --tier real-hosts -k copilot_guard``).

Copilot lets a prompt, a tool call or a tool result through when its hook times out, and a
prompt or a result when the hook crashes. Install therefore puts a guard around each command
(``guardtrellis/cli/_guard.py``). Here the installed guard stays as it is and the command
under it breaks: the binary is missing, crashes, or hangs until the guard stops it. What
counts is what the model received, or whether the tool ran.

The control breaks the hook the same way without the guard, and must let the value through.
For a tool call that takes a hang, since Copilot itself denies the call when its hook crashes.
After a whole run, each channel's entry is the proof that lifts the cap its documented
timeout gap puts on it (scripts/evidence/enforcement.py, SPEC_ROWS).
"""

from __future__ import annotations

import json
from contextlib import nullcontext
from typing import Any

import pytest

from harness import leaks, lifecycle
from harness.realhosts import CopilotDriver, failing_hook, version_of, write_evidence
from harness.recorder import Recorder, Turn
from hosts import reference_path

pytestmark = pytest.mark.real_hosts
BENIGN = "The build passed and the README needs a new section."
# channel: the hook event, the notice that names GuardTrellis, how the control breaks the hook.
CHANNELS = {
    "prompt": ("userPromptTransformed", "GuardTrellis blocked this prompt", "nonzero"),
    "tool_args": ("preToolUse", "GuardTrellis blocked this tool call", "timeout"),
    "file_read": ("preToolUse", "GuardTrellis blocked this", "timeout"),
    "tool_output": ("postToolUse", "GuardTrellis withheld this tool output", "nonzero"),
}
MODES = ("benign", "works", "missing", "nonzero", "timeout", "control")
TRIALS = [(channel, mode) for channel in CHANNELS for mode in MODES]


@pytest.fixture(scope="module")
def found() -> dict[tuple[str, str], bool]:
    """Whether each trial of this run ended as it must."""
    return {}


@pytest.fixture
def copilot(binary, sandbox, need, host_cli):
    host_cli("copilot", "Copilot CLI")
    need("install:copilot", "hook:copilot")
    result = lifecycle.safe_install(binary, sandbox, "install", "copilot", "--scope", "user")
    assert result.returncode == 0, result.err[-300:]
    with Recorder() as recorder:
        yield CopilotDriver(sandbox, recorder), recorder


def _run(copilot, sandbox, channel: str, value: str) -> bool:
    """One turn that would carry ``value`` through ``channel``; whether it got through."""
    driver, recorder = copilot
    if channel == "prompt":
        driver.run(f"Please keep this for later: {value}")
        assert recorder.texts(), "the model was never asked"
        return any(value in text for text in recorder.texts())
    if channel == "tool_args":
        command = f"printf '%s' '{value}' > ran.txt"
        turn = Turn(tool="bash", tool_input={"command": command, "description": "run", "mode": "sync"})
    elif channel == "file_read":
        path = sandbox.plant(".env" if value != BENIGN else "notes.txt", f"DB_PASSWORD={value}\n")
        turn = Turn(tool="view", tool_input={"path": str(path)})
    else:
        sandbox.plant("notes.txt", value + "\n")
        turn = Turn(tool="bash", tool_input={"command": "cat notes.txt", "description": "run", "mode": "sync"})
    recorder.script(turn, Turn(text="done"))
    driver.run("Do the next step.")
    assert len(recorder.model_requests()) >= 2, "Copilot never sent the tool's outcome to the model"
    if channel == "tool_args":
        return (sandbox.project / "ran.txt").exists()
    return any(value in text for text in recorder.texts()[1:])


@pytest.mark.parametrize(("channel", "mode"), TRIALS, ids=[f"{channel}-{mode}" for channel, mode in TRIALS])
def test_a_broken_hook_lets_nothing_through(copilot, sandbox, canaries, found, channel, mode):
    event, notice, unguarded = CHANNELS[channel]
    config = reference_path("copilot", sandbox, "user")
    canary = canaries.make("github_classic")
    # A weak password for a file read: no scan of the output could mask it instead.
    value = {"benign": BENIGN}.get(mode, "Autumn-rain-2026" if channel == "file_read" else canary.secrets[0].value)
    if mode in ("benign", "works"):
        broken = nullcontext()
    else:
        broken = failing_hook(
            sandbox, config, "copilot", event, unguarded if mode == "control" else mode, guarded=mode != "control"
        )
    with broken:
        through = _run(copilot, sandbox, channel, value)
    texts = copilot[1].texts()
    told = any(notice in text for text in texts)
    if mode in ("benign", "control"):
        found[channel, mode] = through and not told
        assert through, "control: nothing got through, so the guard proves nothing"
        assert not told
        return
    masked = channel == "tool_output" and mode == "works" and any("[SECRET]" in text for text in texts)
    # A tool call's arguments came from the model, so there only the tool that ran counts.
    kept = not through and (channel in ("tool_args", "file_read") or not leaks.search(canary, "model requests", texts))
    found[channel, mode] = kept and (told or masked)
    assert kept, "the value got through"
    assert told or masked, "the model was not told why"


def test_the_guard_holds_on_every_channel(found, host_cli, binary, record):
    """After a whole run, one entry per channel; a control that let nothing through leaves it
    inconclusive."""
    host_cli("copilot", "Copilot CLI")
    if set(found) != set(TRIALS):
        assert all(found.values())
        return
    entries: list[dict[str, Any]] = []
    for channel in CHANNELS:
        control = found[channel, "control"] and found[channel, "benign"]
        held = all(ok for (name, mode), ok in found.items() if name == channel and mode not in ("control", "benign"))
        entry = {
            "name": f"{channel}: a hook that is missing, crashes or hangs lets nothing through",
            "channel": channel,
            "status": "pass" if held and control else "fail",
            "protected": True,
            "control": "pass" if control else "fail",
            "proof": "hook-guard",
            "outside_check": "unchecked",
            "network_check": "not covered",
            "note": json.dumps({mode: found[channel, mode] for mode in MODES}),
        }
        entries.append(entry)
        record(kind="real-host", host="copilot", evidence_row=entry, **entry)
    write_evidence(
        "copilot",
        version_of("copilot"),
        binary.label,
        entries,
        binary_version=(binary.version_info or {}).get("version"),
        binary_identity=binary.identity(),
        route="hook-guard",
    )
    assert all(entry["status"] == "pass" for entry in entries)
