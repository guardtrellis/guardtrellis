#!/usr/bin/env python3
"""Measure a hook round trip the way an agent host pays for it (docs/spec/latency.md).

Each run starts a fresh process, pipes in one 10 KB event (gates/thresholds.toml,
[latency] event_bytes), and waits for the answer and the exit: a Claude Code PostToolUse
event whose Bash output is ordinary source text, part of it non-ASCII, so the whole scan
runs, normalised view included, and the answer is an allow. 50 runs after 3 warm-ups; p50
and p95 of the wall time, the budget for this OS, and the child's CPU time, which a busy
machine does not inflate. --sets N repeats the whole measurement and reports the set with
the median p95 (listing every set's), so one lucky set cannot pass the gate.

    measure_latency.py --cmd "python -m guardtrellis" --label interpreter
    measure_latency.py --cmd dist/guardtrellis/guardtrellis --label frozen-onedir \\
        --evidence gates/evidence/latency.json --check

Prints one JSON line per label; --out appends it to a JSON-lines file. --evidence merges
the result into gates/evidence/latency.json, in the envelope scripts/readiness_score.py
reads (measured_on, commit, metrics), keyed by OS and label, so runs on several operating
systems build one file. --check exits 1 when p95 is over this OS's budget. Standard library
only; every write is to a new temporary file renamed into place, never through a link.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import platform
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
# Ordinary source, one line in two with non-ASCII text: the scan then builds its
# normalised view too, the costlier path (review nit 6). Nothing here is a finding.
_LINE = (
    "def handler(request):  # route the request to the matching service and log it\n"
    "    greet(\"Grüße, café, naïve résumé, 東京, Ελληνικά\")  # localised greeting\n"
)


def event_text(size: int) -> bytes:
    """A Claude Code PostToolUse event of exactly ``size`` bytes, the Bash output padded
    with ordinary source text, part of it non-ASCII (no credential, so the scan reads
    everything and allows)."""
    payload: dict[str, Any] = {
        "session_id": "latency",
        "transcript_path": "/tmp/latency/transcript.jsonl",
        "cwd": "/tmp/latency",
        "permission_mode": "default",
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "cat handler.py"},
        "tool_response": {"stdout": "", "stderr": "", "interrupted": False, "isImage": False},
        "tool_use_id": "toolu_latency",
    }

    def encoded(stdout: str) -> bytes:
        payload["tool_response"]["stdout"] = stdout
        # UTF-8, as the hosts send it (JSON.stringify does not escape non-ASCII).
        return json.dumps(payload, ensure_ascii=False).encode("utf-8")

    room = size - len(encoded(""))
    if room < 0:
        raise ValueError("event_bytes is smaller than an empty event")
    text = (_LINE * (room // len(_LINE) + 1))[:room]
    while len(encoded(text)) > size:  # newlines are two bytes once escaped
        text = text[:-1]
    data = encoded(text + " " * (size - len(encoded(text))))
    assert len(data) == size
    return data


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, round(pct / 100 * len(ordered) + 0.5) - 1))
    return ordered[index]


def os_name() -> str:
    return {"darwin": "macos", "win32": "windows"}.get(sys.platform, "linux")


def _child_cpu() -> float:
    try:
        import resource
    except ImportError:  # Windows: no rusage of children
        return float("nan")
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def _load() -> float | None:
    try:
        return round(os.getloadavg()[0], 2)
    except (AttributeError, OSError):
        return None


def measure(argv: list[str], payload: bytes, runs: int, warmup: int, home: str) -> dict[str, Any]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    # The hook writes an audit record per event: keep it out of the real home.
    env.update(
        HOME=home,
        USERPROFILE=home,
        XDG_STATE_HOME=os.path.join(home, "state"),
        XDG_CONFIG_HOME=os.path.join(home, "config"),
        XDG_DATA_HOME=os.path.join(home, "data"),
        XDG_CACHE_HOME=os.path.join(home, "cache"),
        APPDATA=home,
        LOCALAPPDATA=home,
    )
    wall: list[float] = []
    cpu: list[float] = []
    loads: list[float] = []
    for index in range(warmup + runs):
        before = _child_cpu()
        start = time.perf_counter()
        proc = subprocess.run(argv, input=payload, capture_output=True, env=env, cwd=home)
        elapsed = (time.perf_counter() - start) * 1000
        spent = (_child_cpu() - before) * 1000
        if proc.returncode != 0 or proc.stdout.strip() != b"{}":
            sys.stderr.write(proc.stderr.decode(errors="replace")[-2000:])
            raise RuntimeError(f"run {index}: exit {proc.returncode}, expected 0 and an allow")
        if index >= warmup:
            wall.append(elapsed)
            cpu.append(spent)
            load = _load()
            if load is not None:
                loads.append(load)
    record: dict[str, Any] = {
        "p50_ms": round(statistics.median(wall), 1),
        "p95_ms": round(percentile(wall, 95), 1),
        "max_ms": round(max(wall), 1),
        "min_ms": round(min(wall), 1),
    }
    if cpu and cpu[0] == cpu[0]:  # not NaN
        record["cpu_p50_ms"] = round(statistics.median(cpu), 1)
        record["cpu_p95_ms"] = round(percentile(cpu, 95), 1)
    if loads:
        record["load_average_1m"] = [min(loads), max(loads)]
    return record


def _commit() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, timeout=10
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.decode().strip() if out.returncode == 0 else ""


def _write(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` without writing through a link."""
    if path.is_symlink() or path.parent.is_symlink():
        raise OSError(f"{path} or its directory is a symbolic link; refusing to write")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), 0o644)  # mkstemp makes it 0600
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def _append(path: Path, text: str) -> None:
    """Add ``text`` to the end of ``path`` by rewriting it with :func:`_write`, so the
    append, too, never goes through a link (review nit 5)."""
    if path.is_symlink() or path.parent.is_symlink():
        raise OSError(f"{path} or its directory is a symbolic link; refusing to write")
    before = ""
    if path.exists():
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), encoding="utf-8") as handle:
            before = handle.read()
    _write(path, before + text)


def merge_evidence(
    path: Path, record: dict[str, Any], today: dt.date, commit: str
) -> dict[str, Any]:
    """gates/evidence/latency.json with ``record`` under metrics.hook.<os>.<label>."""
    if path.is_symlink() or path.parent.is_symlink():
        raise OSError(f"{path} or its directory is a symbolic link; refusing to use it")
    data: dict[str, Any] = {}
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data.get("metrics"), dict):
            raise ValueError(f"{path}: metrics must be an object")
        if data.get("measured_on") != today.isoformat() or data.get("commit") != commit:
            data = {}  # another day or commit: start over rather than mix builds
    metrics = data.setdefault("metrics", {})
    metrics["event_bytes"] = record["event_bytes"]
    metrics["runs"] = record["runs"]
    entry = {key: record[key] for key in record if key not in ("event_bytes", "runs", "os")}
    metrics.setdefault("hook", {}).setdefault(record["os"], {})[record["label"]] = entry
    data["measured_on"] = today.isoformat()
    data["commit"] = commit
    _write(path, json.dumps(data, indent=2, sort_keys=True) + "\n")
    return data


def _program(argv: list[str]) -> list[str]:
    """The runs start in a temporary HOME, so a relative program path (dist/guardtrellis/
    guardtrellis, as binaries.yml passes it) is made absolute here, against the directory
    this script was started in. A bare name is still looked up on PATH."""
    if argv and not os.path.isabs(argv[0]):
        separators = [os.sep] + ([os.altsep] if os.altsep else [])
        if any(separator in argv[0] for separator in separators):
            return [os.path.abspath(argv[0]), *argv[1:]]
    return argv


def main(argv: list[str] | None = None) -> int:
    with (ROOT / "gates" / "thresholds.toml").open("rb") as handle:
        latency = tomllib.load(handle)["latency"]
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--cmd", required=True, help="Command that starts the CLI")
    parser.add_argument("--label", required=True)
    parser.add_argument("--runs", type=int, default=latency["runs"])
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument(
        "--sets",
        type=int,
        default=1,
        help="repeat the whole measurement; report the set with the median p95",
    )
    parser.add_argument(
        "--judge",
        choices=("median", "best"),
        default="median",
        help="which set's p95 counts: the median (default) or, where the runner's own noise "
        "swamps the build's cost (binaries.yml on macOS), the best; the record says which",
    )
    parser.add_argument("--out", type=Path, help="append the JSON line to this file")
    parser.add_argument("--evidence", type=Path, help="merge into this latency.json")
    parser.add_argument("--check", action="store_true", help="exit 1 when over budget")
    args = parser.parse_args(argv)
    argv_hook = _program(shlex.split(args.cmd)) + ["hook", "claude-code", "--protocol", "1"]
    payload = event_text(latency["event_bytes"])
    sets = []
    with tempfile.TemporaryDirectory(prefix="gt-latency-") as home:
        try:
            for _ in range(max(1, args.sets)):
                sets.append(measure(argv_hook, payload, args.runs, args.warmup, home))
        except RuntimeError as error:
            print(f"measure_latency: {error}", file=sys.stderr)
            return 2
    # The median set by p95 (review nit 6): the best of several flattered the gate. --judge best
    # is for macOS's shared runners only, where one build measured p95 141 ms and 246 ms in two
    # runs (PR #148); Omkar's call, with a real Mac confirming the budget before release.
    ranked = sorted(sets, key=lambda item: item["p95_ms"])
    timing = ranked[0] if args.judge == "best" else ranked[len(sets) // 2]
    if len(sets) > 1:
        timing = {**timing, "sets_p95_ms": [item["p95_ms"] for item in sets], "judged": args.judge}
    record = {
        "label": args.label,
        "os": os_name(),
        "machine": platform.machine(),
        "harness_python": platform.python_version(),
        "command": "hook claude-code --protocol 1 (PostToolUse, Bash output)",
        "runs": args.runs,
        "event_bytes": latency["event_bytes"],
        **timing,
        "budget_p95_ms": latency["p95_ms"][os_name()],
    }
    record["within_budget"] = record["p95_ms"] <= record["budget_p95_ms"]
    line = json.dumps(record)
    print(line)
    if args.out:
        _append(args.out, line + "\n")
    if args.evidence:
        merge_evidence(args.evidence, record, dt.date.today(), _commit())
    return 1 if args.check and not record["within_budget"] else 0


if __name__ == "__main__":
    sys.exit(main())
