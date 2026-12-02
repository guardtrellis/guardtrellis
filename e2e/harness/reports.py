"""Reports: the host x event matrix (markdown), all results (JSON), and enforcement evidence
shaped for ``scripts/readiness_score.py`` (``gates/evidence/enforcement.json``).

Tiers in the evidence: ``contract-tested`` for a channel whose emulated scenarios all pass
and protect (block or redact) somewhere; ``verified`` only from a fresh real-host evidence
file in ``e2e/evidence/`` whose run passed for that host and channel; ``none`` otherwise,
including a channel the host leaves open (a documented gap is never counted as a pass).
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import tomllib
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from . import E2E_ROOT, REPO_ROOT

CHANNELS = ("prompt", "file_read", "tool_args", "tool_output")
POLICY_COLUMNS = ("agent-default", "secrets", "privacy", "audit")
EVIDENCE_DIR = E2E_ROOT / "evidence"


def _thresholds() -> dict[str, Any]:
    return tomllib.loads((REPO_ROOT / "gates" / "thresholds.toml").read_text(encoding="utf-8"))


def _commit() -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=30, check=False,
        ).stdout.strip()  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return ""


def _matrix(results: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in results if r.get("kind") == "matrix"]


def cell(rows: list[dict[str, Any]]) -> str:
    """One matrix cell: FAIL beats everything; then the representative scenario's outcome
    (the secret class, plain canary), marked as a gap where the host cannot protect."""
    if not rows:
        return "-"
    if any(r["status"] == "fail" for r in rows):
        return "FAIL"
    if all(r["status"] == "xfail" for r in rows):
        return "pending"
    done = [r for r in rows if r["status"] != "xfail"]
    pick = [r for r in done if r.get("cls") == "secret" and r.get("form") == "plain"] or done
    first = pick[0]
    shown = "gap" if first["status"] == "gap" else str(first.get("observed") or first.get("expected"))
    return shown if first.get("cls") == "secret" else f"{shown} ({first.get('cls')})"


def render_markdown(results: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    rows = _matrix(results)
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        grouped[(r["host"], r["event"], r["variant"])].append(r)
    lines = [
        "# GuardTrellis end-to-end matrix",
        "",
        f"Binary: `{meta.get('binary')}` (version {meta.get('version')}), tier {meta.get('tier')}, "
        f"seed {meta.get('seed')}, {meta.get('platform')}, {meta.get('date')}.",
        "",
        "Outcome of a planted secret per host event and policy: blocked, redacted, warned, "
        "allowed, gap (the host cannot protect it; documented), FAIL, or pending (awaiting a "
        "workstream). Counts are all scenarios in the cell's row.",
        "",
        "| Host | Event | Variant | " + " | ".join(POLICY_COLUMNS) + " | pass | fail | gap | pending |",
        "| --- | --- | --- | " + " | ".join("---" for _ in POLICY_COLUMNS) + " | ---: | ---: | ---: | ---: |",
    ]
    for (host, event, variant), group in sorted(grouped.items()):
        cells = [cell([r for r in group if r.get("policy") == p]) for p in POLICY_COLUMNS]
        counts = [sum(1 for r in group if r["status"] == s) for s in ("pass", "fail", "gap", "xfail")]
        lines.append(
            f"| {host} | {event} | {variant} | " + " | ".join(cells) + " | " + " | ".join(map(str, counts)) + " |"
        )
    others = [r for r in results if r.get("kind") != "matrix"]
    if others:
        lines += ["", "## Other scenarios", "", "| Kind | Scenario | Status | Note |", "| --- | --- | --- | --- |"]
        for r in others:
            note = str(r.get("note", "")).replace("|", "/")
            lines.append(f"| {r.get('kind')} | {r.get('name', r.get('test'))} | {r['status']} | {note} |")
    failures = [r for r in results if r["status"] == "fail"]
    if failures:
        lines += ["", "## Failures", ""]
        lines += [f"- `{r.get('test')}`: {r.get('note', '')}" for r in failures[:200]]
    return "\n".join(lines) + "\n"


def write_markdown(path: Path, results: list[dict[str, Any]], meta: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(results, meta), encoding="utf-8")


def write_results_json(path: Path, results: list[dict[str, Any]], meta: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"meta": meta, "results": results}, indent=1, default=str), encoding="utf-8")


def _real_host_evidence(today: dt.date, max_age: int, directory: Path = EVIDENCE_DIR) -> dict[str, dict[str, str]]:
    """``{host: {channel: "verified"}}`` from fresh real-host evidence files; a channel with
    any failed result in a fresh file is not verified."""
    verified: dict[str, dict[str, str]] = defaultdict(dict)
    failed: set[tuple[str, str]] = set()
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            measured = dt.date.fromisoformat(str(data["date"])[:10])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if measured > today or (today - measured).days > max_age:
            continue
        for result in data.get("results", []):
            channel = result.get("channel")
            if channel not in CHANNELS:
                continue
            if result.get("status") != "pass":
                failed.add((str(data.get("host")), channel))
            elif result.get("protected"):
                verified[str(data.get("host"))][channel] = "verified"
    for host, channel in failed:
        verified.get(host, {}).pop(channel, None)
    return verified


def enforcement_matrix(
    results: list[dict[str, Any]], today: dt.date | None = None, evidence_dir: Path = EVIDENCE_DIR
) -> dict[str, dict[str, str]]:
    thresholds = _thresholds()
    hosts = thresholds["enforcement"]["hosts"]
    today = today or dt.date.today()
    real = _real_host_evidence(today, int(thresholds["evidence"]["max_age_days"]), evidence_dir)
    by_cell: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in _matrix(results):
        if r.get("channel") in CHANNELS:
            by_cell[(r["host"], r["channel"])].append(r)
    matrix: dict[str, dict[str, str]] = {}
    for host in hosts:
        matrix[host] = {}
        for channel in CHANNELS:
            rows = by_cell.get((host, channel), [])
            tier = "none"
            ran = [r for r in rows if r["status"] != "xfail"]
            if ran and not any(r["status"] == "fail" for r in rows) and len(ran) == len(rows):
                if any(r["status"] == "pass" and r.get("protected") for r in ran):
                    tier = "contract-tested"
            if real.get(host, {}).get(channel) == "verified" and tier == "contract-tested":
                tier = "verified"
            matrix[host][channel] = tier
    return matrix


def write_readiness(path: Path, results: list[dict[str, Any]], meta: dict[str, Any]) -> None:
    today = dt.date.today()
    payload = {
        "measured_on": today.isoformat(),
        "commit": _commit(),
        "source": "e2e/run.py",
        "tier": meta.get("tier"),
        "binary": meta.get("binary"),
        "metrics": {"matrix": enforcement_matrix(results, today)},
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
