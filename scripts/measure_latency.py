#!/usr/bin/env python3
"""Measure how long one CLI call takes, end to end, the way a hook host would pay for it.

Until `guardtrellis hook` exists (WS1.3), the stand-in is `guardtrellis check --stdin`,
which loads the same package and scanners. Each run starts a fresh process, pipes a 10 KB
event in, and waits for it to exit.

    measure_latency.py --cmd "python -m guardtrellis" --label interpreter
    measure_latency.py --cmd dist/guardtrellis/guardtrellis --label frozen-onedir

Writes one JSON line per label to stdout; --out appends it to a file.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import statistics
import subprocess
import sys
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def event_text(size: int) -> bytes:
    # Ordinary source-like text with no secrets, so the scan does its full work and allows.
    line = "def handler(request):  # route the request to the matching service and log it\n"
    text = (line * (size // len(line) + 1))[:size]
    return text.encode("utf-8")


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, round(pct / 100 * len(ordered) + 0.5) - 1))
    return ordered[index]


def main() -> int:
    with (ROOT / "gates" / "thresholds.toml").open("rb") as handle:
        latency = tomllib.load(handle)["latency"]
    parser = argparse.ArgumentParser()
    parser.add_argument("--cmd", required=True, help="Command that starts the CLI")
    parser.add_argument("--label", required=True)
    parser.add_argument("--runs", type=int, default=latency["runs"])
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    argv = shlex.split(args.cmd) + ["check", "--stdin", "--stage", "tool", "--policy", "secrets", "--format", "json"]
    payload = event_text(latency["event_bytes"])
    samples = []
    for i in range(args.warmup + args.runs):
        start = time.perf_counter()
        proc = subprocess.run(argv, input=payload, capture_output=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        elapsed = (time.perf_counter() - start) * 1000
        if proc.returncode != 0:
            print(proc.stderr.decode(errors="replace"), file=sys.stderr)
            return 1
        if i >= args.warmup:
            samples.append(elapsed)
    os_name = {"darwin": "macos", "win32": "windows"}.get(sys.platform, "linux")
    record = {
        "label": args.label,
        "os": os_name,
        "machine": platform.machine(),
        "harness_python": platform.python_version(),
        "runs": args.runs,
        "event_bytes": latency["event_bytes"],
        "p50_ms": round(statistics.median(samples), 1),
        "p95_ms": round(percentile(samples, 95), 1),
        "max_ms": round(max(samples), 1),
        "budget_p95_ms": latency["p95_ms"][os_name],
    }
    record["within_budget"] = record["p95_ms"] <= record["budget_p95_ms"]
    line = json.dumps(record)
    print(line)
    if args.out:
        with args.out.open("a") as handle:
            handle.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
