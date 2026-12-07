"""Bounded, explicit app boundaries; mock replaces transport only, never scanners."""

from __future__ import annotations

import hashlib
import json
import math
import platform
import statistics
from importlib.metadata import version
from pathlib import Path
from time import perf_counter_ns

from guardtrellis import Action, Guard, InvisibleScanner, PIIScanner, SecretScanner, Stage

MAX_BYTES = 8_000
# Synthetic sample inputs (fabricated tokens and addresses), kept as data in fixtures/.
_SAMPLES = json.loads(
    (Path(__file__).with_name("fixtures") / "samples.json").read_text(encoding="utf-8")
)
EXAMPLES: dict[str, str] = _SAMPLES["examples"]
RETRIEVAL: dict[str, str] = _SAMPLES["retrieval"]


def guard(policy):
    # The SDK's default detector pack (disguised and encoded keys included), plus its opt-in
    # connection-string families. Every decision is the SDK's; the demo only configures it.
    secrets = SecretScanner(connection_strings=True, extended_uris=True, stripe_keys=True)
    scanners = [secrets, PIIScanner(action=Action(policy)), InvisibleScanner()]
    return Guard(
        input_scanners=scanners,
        retrieval_scanners=scanners,
        output_scanners=scanners,
        max_chars=32_000,
    )


def extract(name, content):
    start = perf_counter_ns()
    if not name.lower().endswith((".txt", ".md")) or len(content) > MAX_BYTES:
        raise ValueError("Use UTF-8 .txt or .md, at most 8,000 bytes.")
    text = content.decode("utf-8", errors="strict")
    validate_text(text)
    return text, (perf_counter_ns() - start) / 1e6


def validate_text(text):
    if not isinstance(text, str) or not text.strip() or len(text.encode()) > MAX_BYTES:
        raise ValueError("Text must contain 1–8,000 UTF-8 bytes.")
    if any(ord(c) < 32 and c not in "\n\r\t" for c in text):
        raise ValueError("Binary/control-character documents are unsupported.")


def workflow_steps(text, policy, retrieval, protected):
    start = perf_counter_ns()
    checker = guard(policy)
    steps = []
    calls = 0
    guard_ms = model_ms = paused_ms = 0.0

    def check(candidate, stage):
        nonlocal guard_ms
        tick = perf_counter_ns()
        result = checker.scan(candidate, stage=stage) if protected else None
        elapsed = (perf_counter_ns() - tick) / 1e6 if protected else 0.0
        guard_ms += elapsed
        accepted = result is None or result.accepted
        checked = candidate if result is None else result.require_text() if accepted else None
        steps.append(
            {
                "stage": stage.value,
                "candidate": candidate,
                "checked": checked,
                "decision": result.action.value if result else "BYPASS",
                "diagnostics": result.diagnostics() if result else None,
                "guard_ms": elapsed,
                "outgoing": None,
            }
        )
        return checked

    def send(candidate):
        nonlocal calls, model_ms, paused_ms
        checked = check(candidate, Stage.INPUT)
        if checked is None:
            return None
        # This is the exact contents string passed to the Gemini adapter (not HTTP headers).
        tick = perf_counter_ns()
        response, elapsed, failed = yield checked
        paused_ms += (perf_counter_ns() - tick) / 1e6
        steps[-1]["outgoing"] = checked
        calls += 1
        model_ms += elapsed
        if failed:
            raise ValueError("Provider call failed")
        return check(response, Stage.OUTPUT)

    error = None
    result = None
    try:
        result = yield from send(text)
        if result is not None and retrieval != "none":
            checked_retrieval = check(RETRIEVAL[retrieval], Stage.RETRIEVAL)
            if checked_retrieval is not None:
                result = yield from send(
                    f"Task: {steps[0]['checked']}\nFirst answer: {result}\n"
                    f"Retrieved guide: {checked_retrieval}\nGive a final summary."
                )
            else:
                result = None
    except Exception:
        error = "Workflow failed; exception details suppressed. No fallback request was made."
    return {
        "steps": steps,
        "calls": calls,
        "result": result,
        "error": error,
        "guard_ms": guard_ms,
        "model_ms": model_ms,
        "total_ms": (perf_counter_ns() - start) / 1e6 - paused_ms + model_ms,
    }


def invoke(model, text):
    start = perf_counter_ns()
    try:
        return model(text), (perf_counter_ns() - start) / 1e6, False
    except Exception:
        return None, (perf_counter_ns() - start) / 1e6, True


def workflow(text, policy, retrieval, model, protected):
    steps = workflow_steps(text, policy, retrieval, protected)
    try:
        outgoing = next(steps)
        while True:
            outgoing = steps.send(invoke(model, outgoing))
    except StopIteration as done:
        return done.value


def mock_model(text):
    return "Synthetic mock summary " + hashlib.sha256(text.encode()).hexdigest()[:12]


def summary(values):
    ordered = sorted(values)
    return {
        "n": len(values),
        "median": statistics.median(values),
        "p95": ordered[math.ceil(len(values) * 0.95) - 1],
        "p99": ordered[math.ceil(len(values) * 0.99) - 1] if len(values) >= 100 else None,
    }


def benchmark(text, policy, retrieval, runs):
    if type(runs) is not int or not 5 <= runs <= 200:
        raise ValueError("Choose 5–200 mock repetitions.")
    validate_text(text)
    for _ in range(3):
        workflow(text, policy, retrieval, mock_model, True)
    samples = []
    for i in range(runs):
        pair = {}
        # Alternate order to reduce systematic order bias.
        for protected in [False, True] if i % 2 else [True, False]:
            r = workflow(text, policy, retrieval, mock_model, protected)
            pair["protected" if protected else "unprotected"] = {
                key: r[key] for key in ("guard_ms", "model_ms", "total_ms", "calls", "error")
            }
        pair["added_total_ms"] = pair["protected"]["total_ms"] - pair["unprotected"]["total_ms"]
        samples.append(pair)
    return {
        "mode": "mock; no provider/network latency",
        "version": version("guardtrellis"),
        "python": platform.python_version(),
        "os": platform.system(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "policy": {
            "secrets": "block",
            "connection_strings": "block",
            "pii": policy,
            "invisible": "warn",
        },
        "retrieval": retrieval,
        "input_bytes": len(text.encode()),
        "input_chars": len(text),
        "input_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "warmups": 3,
        "extraction": "excluded; measured separately during upload",
        "percentile_method": "nearest rank; p99 only at n >= 100; exploratory tails",
        "samples": samples,
        "summary_ms": {
            lane: {
                metric: summary([s[lane][metric] for s in samples])
                for metric in ("guard_ms", "model_ms", "total_ms")
            }
            for lane in ("protected", "unprotected")
        },
        "added_total_ms": summary([s["added_total_ms"] for s in samples]),
    }
