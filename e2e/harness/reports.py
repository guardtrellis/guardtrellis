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
    return tomllib.loads(
        (REPO_ROOT / "gates" / "thresholds.toml").read_text(encoding="utf-8")
    )  # fs-ok: a report or evidence file the user named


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


def _network_line(results: list[dict[str, Any]]) -> str:
    """Hook, install, delivery and performance runs get their own network namespace with
    only loopback; real-host runs keep the network their CLI needs."""
    open_runs = [r for r in results if r.get("network_check") == "not covered"]
    isolated = [r for r in results if r.get("network_check") == "isolated"]
    line = f"Network: {len(isolated)} scenarios ran with loopback only (nothing else to reach)"
    if open_runs:
        line += f"; NOT COVERED in {len(open_runs)} real-host results (the CLI needs the network)"
    return line + "."


def _partial_line(results: list[dict[str, Any]]) -> str:
    checked = [r for r in results if "outside_check" in r]
    partial = [r for r in checked if r["outside_check"] == "unchecked"]
    if not partial:
        return f"checked in all {len(checked)} scenarios."
    return f"PARTIAL: unchecked in {len(partial)} of {len(checked)} scenarios (each says why in its note)."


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
        f"Writes outside the sandbox: {meta.get('outside_check', 'not recorded')}; " + _partial_line(results),
        "",
        _network_line(results),
        "",
        "Outcome of a planted secret per host event and policy: blocked, redacted, warned, "
        "allowed, gap (the host cannot protect it; decision-table.md says so) or FAIL. "
        "Counts are all scenarios in the row.",
        "",
        "| Host | Event | Variant | " + " | ".join(POLICY_COLUMNS) + " | pass | fail | gap |",
        "| --- | --- | --- | " + " | ".join("---" for _ in POLICY_COLUMNS) + " | ---: | ---: | ---: |",
    ]
    for (host, event, variant), group in sorted(grouped.items()):
        cells = [cell([r for r in group if r.get("policy") == p]) for p in POLICY_COLUMNS]
        counts = [sum(1 for r in group if r["status"] == s) for s in ("pass", "fail", "gap")]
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
    path.parent.mkdir(parents=True, exist_ok=True)  # fs-ok: a report or evidence file the user named
    path.write_text(render_markdown(results, meta), encoding="utf-8")  # fs-ok: a report or evidence file the user named


def write_results_json(path: Path, results: list[dict[str, Any]], meta: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)  # fs-ok: a report or evidence file the user named
    path.write_text(
        json.dumps({"meta": meta, "results": results}, indent=1, default=str), encoding="utf-8"
    )  # fs-ok: a report or evidence file the user named


def _real_host_evidence(
    today: dt.date, max_age: int, directory: Path, identity: str | None, live: list[dict[str, Any]] | None = None
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """``({host: {channel: "verified"}}, files used)`` from fresh evidence files for this
    build (``binary_identity``, from ``Binary.identity()``: the file's digest or the git
    commit; never the version string, which every development build shares), written by
    this run or an earlier one, and from this run's real-host results. An entry counts only
    with its positive control passed; any failed entry for a host and channel, in any file
    used, withdraws it."""
    verified: dict[str, dict[str, str]] = defaultdict(dict)
    failed: set[tuple[str, str]] = set()
    used: list[str] = []
    sources: list[tuple[str, str, list[dict[str, Any]]]] = []
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))  # fs-ok: a report or evidence file the user named
            measured = dt.date.fromisoformat(str(data["date"])[:10])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if measured > today or (today - measured).days >= max_age:  # verified expires at max_age
            continue
        if identity is None or data.get("binary_identity") != identity:
            continue  # evidence about another build says nothing about this one
        sources.append((path.name, str(data.get("host")), list(data.get("results", []))))
    if live:
        by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in live:
            by_host[str(r.get("host"))].append(r)
        sources += [("this run", host, rows) for host, rows in by_host.items()]
    for name, host, rows in sources:
        used.append(name)
        for result in rows:
            channel = result.get("channel")
            if channel not in CHANNELS:
                continue
            if result.get("status") != "pass" or result.get("control") != "pass":
                failed.add((host, channel))
            else:
                verified[host][channel] = "verified"
    for host, channel in failed:
        verified.get(host, {}).pop(channel, None)
    return verified, sorted(set(used))


# Results that bear on a host's channel besides the matrix: a failure in any of them means
# the channel is not shown to be enforced.
CHANNEL_KINDS = ("matrix", "fail-closed", "robustness")


# Gaps that leave the channel at none. Cursor's late read deny remains unenforced,
# but the separate Read path gate can earn partial credit (see coverage).
HARD_GAP_KINDS = ("unprotected", "unenforced")


def hard_gaps() -> dict[tuple[str, str], list[str]]:
    """``{(host, channel): [gap texts]}`` for every hooked event of the channel that a
    decision-table.md gap row of a ``HARD_GAP_KINDS`` kind names."""
    from . import payloads, spec

    found: dict[tuple[str, str], list[str]] = defaultdict(list)
    for variant in payloads.VARIANTS:
        if variant.channel not in CHANNELS:
            continue
        for gap in spec.gaps_for(variant.host, variant.event_key, variant.tool_hint):
            if (variant.host, variant.event_key, gap.kind) == ("cursor", "beforeReadFile", "unenforced"):
                continue
            if gap.kind in HARD_GAP_KINDS:
                note = f"{variant.event_key}: {gap.text}"
                if note not in found[(variant.host, variant.channel)]:
                    found[(variant.host, variant.channel)].append(note)
    return dict(found)


def coverage(
    results: list[dict[str, Any]],
    today: dt.date | None = None,
    evidence_dir: Path = EVIDENCE_DIR,
    identity: str | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Per host and channel: the tier and exactly what it rests on. A channel with an
    hard gap is "none". Cursor file reads require a protected path denial and
    remain capped even if the real host passes."""
    thresholds = _thresholds()
    hosts = thresholds["enforcement"]["hosts"]
    today = today or dt.date.today()
    live = [r for r in results if r.get("kind") == "real-host"]
    real, used = _real_host_evidence(today, int(thresholds["evidence"]["max_age_days"]), evidence_dir, identity, live)
    holes = hard_gaps()
    by_cell: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        if r.get("kind") in CHANNEL_KINDS and r.get("channel") in CHANNELS:
            by_cell[(r["host"], r["channel"])].append(r)
    found: dict[str, dict[str, dict[str, Any]]] = {}
    for host in hosts:
        found[host] = {}
        for channel in CHANNELS:
            rows = by_cell.get((host, channel), [])
            counts = {s: sum(1 for r in rows if r["status"] == s) for s in ("pass", "gap", "fail", "xfail")}
            counts["unchecked"] = sum(1 for r in rows if r.get("outside_check") == "unchecked")
            protecting = sum(
                1 for r in rows if r["status"] == "pass" and r.get("protected", True) and r.get("kind") == "matrix"
            )
            path_only = (host, channel) == ("cursor", "file_read")
            if path_only:
                protecting = sum(
                    1
                    for r in rows
                    if r.get("kind") == "matrix"
                    and r.get("status") == "pass"
                    and r.get("protected") is True
                    and r.get("event") == "preToolUse"
                    and r.get("variant") == "Read"
                    and r.get("policy") == "agent-default"
                    and r.get("cls") == "sensitive_path"
                    and r.get("observed") == "blocked"
                )
            gaps = holes.get((host, channel), [])
            tier = "none"
            if rows and counts["fail"] == counts["xfail"] == counts["unchecked"] == 0 and protecting and not gaps:
                tier = "contract-tested"
            verified = real.get(host, {}).get(channel) == "verified"
            if verified and tier == "contract-tested" and not path_only:
                tier = "verified"
            found[host][channel] = {
                "tier": tier,
                "scenarios": len(rows),
                **counts,
                "protecting_passes": protecting,
                "hard_gaps": gaps,
                "real_host": "verified" if verified else None,
                "evidence": used if verified else [],
            }
    return found


def enforcement_matrix(
    results: list[dict[str, Any]],
    today: dt.date | None = None,
    evidence_dir: Path = EVIDENCE_DIR,
    identity: str | None = None,
) -> dict[str, dict[str, str]]:
    return {
        host: {channel: cell["tier"] for channel, cell in channels.items()}
        for host, channels in coverage(results, today, evidence_dir, identity).items()
    }


def write_readiness(
    path: Path, results: list[dict[str, Any]], meta: dict[str, Any], evidence_dir: Path = EVIDENCE_DIR
) -> None:
    today = dt.date.today()
    cells = coverage(results, today, evidence_dir, meta.get("identity"))
    payload = {
        "measured_on": today.isoformat(),
        "commit": _commit(),
        "source": "e2e/run.py",
        "tier": meta.get("tier"),
        "binary": meta.get("binary"),
        "binary_version": meta.get("version"),
        "binary_identity": meta.get("identity"),
        "metrics": {"matrix": {h: {c: cell["tier"] for c, cell in channels.items()} for h, channels in cells.items()}},
        "coverage": cells,
        "rules": (
            "contract-tested: every emulated matrix, fail-closed and robustness result for the host and channel "
            "passed with its outside-write check complete, none pending, and at least one matrix scenario passed "
            "protected; documented gaps never count, "
            "and a hard gap leaves it at none. Cursor file reads need an early path denial and are capped. "
            "verified: also a passing real-host result with a passing positive control, from this run or from a "
            "fresh e2e/evidence file for the same build (binary_identity: the file's sha256 or the git commit)."
        ),
    }
    path.parent.mkdir(parents=True, exist_ok=True)  # fs-ok: a report or evidence file the user named
    path.write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )  # fs-ok: a report or evidence file the user named
