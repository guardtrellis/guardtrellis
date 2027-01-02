"""Performance smoke: p95 hook round trip for a 10 KB event, recorded against
``gates/thresholds.toml`` ``[latency]``. The number is reported, never a failure: WS1.4b
owns the latency gate."""

from __future__ import annotations

import json
import statistics
import sys
import tomllib

from harness import REPO_ROOT, payloads
from harness.binary import spawn

WARMUPS = 3


def _thresholds() -> dict:
    return tomllib.loads((REPO_ROOT / "gates" / "thresholds.toml").read_text(encoding="utf-8"))[
        "latency"
    ]  # fs-ok: thresholds in the checkout


def _os() -> str:
    return {"darwin": "macos", "win32": "windows"}.get(sys.platform, "linux")


def test_hook_round_trip_p95_for_a_10kb_event(binary, sandbox, need, record) -> None:
    need("hook:claude-code")
    latency = _thresholds()
    size, runs = int(latency["event_bytes"]), int(latency["runs"])
    budget = float(latency["p95_ms"][_os()])
    variant = next(v for v in payloads.VARIANTS if v.id == "claude-code/PreToolUse/Bash")
    words = "lorem ipsum dolor sit amet consectetur adipiscing elit "
    event = payloads.build(variant, sandbox, "x")
    event.payload["tool_input"]["command"] = "echo " + (words * (size // len(words) + 1))
    raw = json.dumps(event.payload).encode()
    assert size <= len(raw) <= size + 1024
    argv = [*binary.argv, "hook", "claude-code", "--protocol", "1", "--event", "PreToolUse"]
    timings = []
    for index in range(WARMUPS + runs):
        result = spawn(argv, env=sandbox.env(), cwd=sandbox.project, stdin=raw, timeout=60, confine_to=sandbox.root)
        assert result.returncode == 0 and result.json_object() is not None
        if index >= WARMUPS:
            timings.append(result.duration_ms)
    timings.sort()
    p95 = timings[min(len(timings) - 1, int(round(0.95 * len(timings))) - 1)]
    p50 = statistics.median(timings)
    note = f"p50 {p50:.0f} ms, p95 {p95:.0f} ms over {runs} runs ({len(raw)} bytes); budget {budget:.0f} ms on {_os()}"
    status = "info" if p95 <= budget else "over budget"  # reported, never a pass or a failure
    record(kind="performance", name="hook round trip, 10 KB event", status=status, note=note, p95_ms=round(p95, 1))
    print(f"\n{note} ({'within' if p95 <= budget else 'OVER'} budget)")
