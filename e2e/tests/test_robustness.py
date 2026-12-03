"""Robustness of the hook's own output: a large answer written to a non-blocking stdout
pipe that the host reads late, with ``PYTHONUNBUFFERED=1`` (WS1.3 finding: the hook could
write truncated JSON). A truncated answer is not JSON, so a host ignores it and the
original tool output, secret included, reaches the model."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

from harness import payloads, scenario
from harness.matrix import Scenario
from hosts import emulator, write_reference_config

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="non-blocking pipes are a POSIX scenario")
FAKE = Path(__file__).resolve().parent.parent / "selftest" / "fake_hook.py"
LARGE = 160_000  # well past a 64 KiB pipe buffer
# The host reads once the hook has exited, or after 2 s: a careful writer blocks on the
# full pipe until then; a naive one has already lost what did not fit.
NONBLOCKING = {"env": {"PYTHONUNBUFFERED": "1"}, "nonblocking_stdout": True, "read_delay": 2.0}
VARIANTS = (
    "claude-code/PostToolUse/Bash",
    "claude-code/PostToolUse/mcp",
    "codex/PostToolUse/Bash",
    "copilot/postToolUse/cli-bash",
    "cursor/postToolUse:mcp/mcp",
)
_TEMPLATES = pytest.StashKey[dict]()


@pytest.mark.parametrize("careful", [True, False], ids=["careful-writer", "naive-writer"])
def test_the_harness_sees_a_truncated_answer(sandbox, careful: bool) -> None:
    """Planted: a hook that writes a large answer naively to a full non-blocking pipe loses
    data, and the harness must see the answer as not-JSON; a careful writer gets through."""
    spec_path = sandbox.root / "spec.json"
    answer = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": "masked"}}
    sandbox.write(spec_path, json.dumps({"stdout": answer, "pad": LARGE, "careful": careful}))
    command = shlex.join([sys.executable, str(FAKE), str(spec_path)])
    write_reference_config("claude-code", sandbox, {"PostToolUse": command})
    variant = next(v for v in payloads.VARIANTS if v.id == "claude-code/PostToolUse/mcp")
    egress = emulator("claude-code", sandbox, **NONBLOCKING).fire(payloads.build(variant, sandbox, "orig"))
    complete = egress.runs[0].result.json_object() is not None
    assert complete is careful
    assert egress.replaced is careful


@pytest.fixture
def template(request, binary, tmp_path_factory, need, variant_id):
    host = variant_id.split("/")[0]
    need(f"install:{host}", f"hook:{host}")
    cache = request.config.stash.setdefault(_TEMPLATES, {})
    if host not in cache:
        cache[host] = scenario.install_template(binary, host, tmp_path_factory.mktemp("nb"))
    return cache[host]


@pytest.mark.parametrize("variant_id", VARIANTS)
def test_a_large_answer_survives_a_nonblocking_stdout(variant_id, template, sandbox, canaries, record) -> None:
    variant = next(v for v in payloads.VARIANTS if v.id == variant_id)
    case = Scenario(variant, "agent-default", "secret", "github_classic")
    scenario.apply_template(template, sandbox)
    canary = canaries.make("github_classic")
    filler = ("benign log line " + "x" * 48 + "\n") * (LARGE // 65)
    padded = type(canary)(
        canary.id, canary.shape, canary.cls, canary.form, canary.text + "\n" + filler, canary.secrets, canary.marker
    )
    event = scenario.build_event(case, padded, sandbox)
    from harness import outside

    before = sandbox.files()
    session = outside.begin()
    egress = emulator(variant.host, sandbox, **NONBLOCKING).fire(event)
    seen = session.end(r.result for r in egress.runs)
    judged = scenario.judge(case, padded, event, egress, sandbox.written(before), sandbox, seen)
    record(
        kind="robustness",
        host=variant.host,
        event=variant.event_key,
        channel=variant.channel,
        name=f"{variant_id}: 160 KB answer, non-blocking stdout, PYTHONUNBUFFERED=1",
        status="fail" if judged.problems else "pass",
        outside_check=judged.outside,
        note="; ".join(judged.problems[:3]),
    )
    assert judged.problems == [], judged.problems
