#!/usr/bin/env python3
"""Compute the GuardTrellis readiness score and check a wave gate.

The score is a weighted average of nine dimensions (weights in gates/thresholds.toml).
Each dimension is scored by a formula in this file from metrics that CI jobs write to
gates/evidence/<dimension>.json. A dimension with no fresh evidence falls back to the
28 Nov baseline (gates/baseline.toml) and is reported as "baseline", not "measured".

Usage:
    python scripts/readiness_score.py                 # print the score table
    python scripts/readiness_score.py --wave 1        # also check the Wave 1 gate; exit 1 if it fails
    python scripts/readiness_score.py --format json   # machine-readable output
    python scripts/readiness_score.py --format markdown --wave 2   # table for the gate issue

This file is a protected path: its formulas are part of the gate, so a change needs
approval from a code owner.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DIMENSIONS = (
    "code_quality",
    "detection",
    "enforcement",
    "robustness",
    "platform",
    "install",
    "release_security",
    "docs",
    "distribution",
)


class EvidenceError(ValueError):
    """Evidence exists but is malformed; the gate must not silently ignore it."""


def _clamp(value: float) -> float:
    if not math.isfinite(value):
        raise EvidenceError("a score must be a finite number")
    return max(0.0, min(10.0, round(value, 2)))


def _number(metrics: dict[str, Any], key: str) -> float:
    value = metrics[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise EvidenceError(f"{key} must be a finite number, got {value!r}")
    if value < 0:
        raise EvidenceError(f"{key} must not be negative")
    return float(value)


def _flag(metrics: dict[str, Any], key: str, default: bool | None = None) -> bool:
    if key not in metrics and default is not None:
        return default
    value = metrics[key]
    if not isinstance(value, bool):
        raise EvidenceError(f"{key} must be true or false, got {value!r}")
    return value


def _rate(metrics: dict[str, Any], hit: str, total: str) -> float:
    numerator, denominator = _number(metrics, hit), _number(metrics, total)
    if denominator <= 0:
        raise EvidenceError(f"{total} must be positive")
    if numerator > denominator:
        raise EvidenceError(f"{hit} ({numerator:g}) cannot exceed {total} ({denominator:g})")
    return numerator / denominator


# --- Formulas. Each takes the evidence metrics and returns a 0-10 score. ---------------


def score_code_quality(m: dict[str, Any], t: dict[str, Any]) -> float:
    # Up to 8 without mutation testing, which arrives in Wave 3.
    passing = 1.0 if _number(m, "tests_failed") == 0 and _number(m, "tests_passed") > 0 else 0.0
    mutation = _number(m, "mutation_score") if "mutation_score" in m else 0.0
    if mutation > 1:
        raise EvidenceError("mutation_score is a fraction between 0 and 1")
    return _clamp(10 * (0.5 * passing + 0.2 * _flag(m, "typecheck_ok") + 0.1 * _flag(m, "lint_ok") + 0.2 * mutation))


def score_detection(m: dict[str, Any], t: dict[str, Any]) -> float:
    secrets = _rate(m, "secret_formats_caught_default", "secret_formats_total")
    disguises = _rate(m, "disguises_caught_default", "disguises_total")
    pii = _rate(m, "pii_cases_caught_default", "pii_cases_total")
    limit = t["detection"]["max_blocking_per_100k_lines"]
    # Required: a run that skipped or failed the real-file corpus must not score as clean.
    real_files = _number(m, "real_file_blocking_per_100k_lines")
    clean = _number(m, "benign_false_positives") == 0 and real_files <= limit
    return _clamp(10 * (0.45 * secrets + 0.20 * disguises + 0.20 * pii + 0.15 * clean))


ENFORCEMENT_CHANNELS = {"prompt": 0.25, "file_read": 0.25, "tool_args": 0.25, "tool_output": 0.25}
ENFORCEMENT_TIERS = {"verified": 1.0, "contract-tested": 0.6, "experimental": 0.2, "none": 0.0}


def score_enforcement(m: dict[str, Any], t: dict[str, Any]) -> float:
    # m["matrix"] = {host: {channel: tier}}. The hosts counted come from thresholds.toml, so
    # leaving a host out of the evidence scores it as "none" instead of shrinking the average.
    matrix = m["matrix"]
    if not isinstance(matrix, dict):
        raise EvidenceError("matrix must be an object")
    hosts: list[str] = t["enforcement"]["hosts"]
    unknown = set(matrix) - set(hosts)
    if unknown:
        raise EvidenceError(f"matrix names hosts not in thresholds.toml: {sorted(unknown)}")
    total = 0.0
    for host in hosts:
        channels = matrix.get(host, {})
        if not isinstance(channels, dict):
            raise EvidenceError(f"{host} must map channels to tiers")
        extra = set(channels) - set(ENFORCEMENT_CHANNELS)
        if extra:
            raise EvidenceError(f"{host}: unknown channels {sorted(extra)}")
        for channel, weight in ENFORCEMENT_CHANNELS.items():
            tier = channels.get(channel, "none")
            if tier not in ENFORCEMENT_TIERS:
                raise EvidenceError(f"{host}.{channel}: unknown tier {tier!r}")
            total += weight * ENFORCEMENT_TIERS[tier]
    return _clamp(10 * total / len(hosts))


def _entry_days(m: dict[str, Any], key: str) -> dict[str, Any]:
    days = m.get(key, {})
    if not isinstance(days, dict) or not all(isinstance(v, dict) for v in days.values()):
        raise EvidenceError(f"{key} must map hosts to {{channel: date}}")
    return days


def _entry_day(key: str, host: str, channel: str, value: Any, today: dt.date) -> dt.date:
    try:
        day = dt.date.fromisoformat(value)
    except (TypeError, ValueError) as error:
        raise EvidenceError(f"{key} {host}.{channel}: {error}") from error
    if day > today:
        raise EvidenceError(f"{key} {host}.{channel} is in the future")
    return day


def expire_verified(m: dict[str, Any], measured_on: str, today: dt.date, max_age: int) -> dict[str, Any]:
    """The metrics with each verified entry whose real-host evidence is max_age days old or
    more downgraded: verified host evidence expires at that age. The entry keeps the
    contract-tested credit only when a contract test of that same entry is recorded
    (m["contract_tested_on"][host][channel]) and still counts: the contract evidence expires
    only past max_age (as load_evidence). Without one it gets none. An entry's verified day
    is m["verified_on"][host][channel] (scripts/evidence/enforcement.py), else measured_on."""
    verified_on, contract_on = _entry_days(m, "verified_on"), _entry_days(m, "contract_tested_on")
    matrix = m.get("matrix")
    if not isinstance(matrix, dict) or not all(isinstance(v, dict) for v in matrix.values()):
        return m  # score_enforcement says what is wrong
    aged: dict[str, dict[str, Any]] = {}
    for host, channels in matrix.items():
        aged[host] = dict(channels)
        for channel, tier in channels.items():
            if tier != "verified":
                continue
            day = _entry_day("verified_on", host, channel, verified_on.get(host, {}).get(channel, measured_on), today)
            if (today - day).days < max_age:
                continue
            tested = contract_on.get(host, {}).get(channel)
            if tested is None:
                aged[host][channel] = "none"
                continue
            tested_day = _entry_day("contract_tested_on", host, channel, tested, today)
            aged[host][channel] = "contract-tested" if (today - tested_day).days <= max_age else "none"
    return {**m, "matrix": aged}


def score_robustness(m: dict[str, Any], t: dict[str, Any]) -> float:
    fail_closed = _rate(m, "hosts_fail_closed", "hosts_total")
    return _clamp(
        10
        * (
            0.30 * _flag(m, "large_input_ok")
            + 0.30 * fail_closed
            + 0.20 * _flag(m, "fuzz_ok", default=False)
            + 0.20 * _flag(m, "property_tests_ok")
        )
    )


def score_platform(m: dict[str, Any], t: dict[str, Any]) -> float:
    return _clamp(10 * _rate(m, "cells_green", "cells_required"))


def score_install(m: dict[str, Any], t: dict[str, Any]) -> float:
    limit = t["install"]["max_seconds"]
    seconds = m["install_to_block_seconds"]
    if not isinstance(seconds, dict):
        raise EvidenceError("install_to_block_seconds must map OS to seconds")
    within = sum(1 for os_name in ("linux", "macos", "windows") if os_name in seconds and _number(seconds, os_name) < limit)
    return _clamp(7 * within / 3 + 3 * _flag(m, "no_python_required"))


RELEASE_CHECKS = (
    "trusted_publishing",
    "attestations",
    "macos_signed",
    "windows_signed",
    "sbom",
    "code_scanning",
    "fuzzing",
)


def score_release_security(m: dict[str, Any], t: dict[str, Any]) -> float:
    return _clamp(10 * sum(_flag(m, k, default=False) for k in RELEASE_CHECKS) / len(RELEASE_CHECKS))


def score_docs(m: dict[str, Any], t: dict[str, Any]) -> float:
    quickstarts = _rate(m, "quickstarts_tested", "hosts_supported")
    return _clamp(10 * (0.7 * quickstarts + 0.3 * _flag(m, "security_model_page")))


def score_distribution(m: dict[str, Any], t: dict[str, Any]) -> float:
    return _clamp(10 * _rate(m, "channels_published", "channels_planned"))


FORMULAS = {
    "code_quality": score_code_quality,
    "detection": score_detection,
    "enforcement": score_enforcement,
    "robustness": score_robustness,
    "platform": score_platform,
    "install": score_install,
    "release_security": score_release_security,
    "docs": score_docs,
    "distribution": score_distribution,
}


# --- Evidence, scoring and gates. ---------------------------------------------------


@dataclass
class Dimension:
    name: str
    weight: float
    score: float
    source: str  # "measured" or "baseline"
    detail: str = ""


@dataclass
class Report:
    total: float
    dimensions: list[Dimension]
    gate: str | None = None
    gate_passed: bool | None = None
    gate_failures: list[str] = field(default_factory=list)
    metrics: dict[str, dict[str, Any]] = field(default_factory=dict)  # measured dimensions only


def load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def load_evidence(evidence_dir: Path, name: str, max_age_days: int, today: dt.date) -> dict[str, Any] | None:
    path = evidence_dir / f"{name}.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
        measured_on = dt.date.fromisoformat(data["measured_on"])
        metrics = data["metrics"]
    except (KeyError, ValueError, TypeError) as error:
        raise EvidenceError(f"{path.name}: {error}") from error
    if not isinstance(metrics, dict):
        raise EvidenceError(f"{path.name}: metrics must be an object")
    if measured_on > today:
        raise EvidenceError(f"{path.name}: measured_on {measured_on} is in the future")
    if (today - measured_on).days > max_age_days:
        return None
    return {"metrics": metrics, "measured_on": measured_on.isoformat(), "commit": data.get("commit", "")}


def compute(
    thresholds: dict[str, Any],
    baseline: dict[str, Any],
    evidence_dir: Path,
    today: dt.date,
) -> Report:
    weights: dict[str, float] = thresholds["score"]["weights"]
    if set(weights) != set(DIMENSIONS):
        raise EvidenceError("weights must name exactly the nine dimensions")
    if abs(sum(weights.values()) - 1.0) > 1e-9:
        raise EvidenceError("weights must sum to 1.0")
    max_age = thresholds["evidence"]["max_age_days"]
    dims: list[Dimension] = []
    measured: dict[str, dict[str, Any]] = {}
    for name in DIMENSIONS:
        evidence = load_evidence(evidence_dir, name, max_age, today)
        if evidence is None:
            dims.append(
                Dimension(name, weights[name], float(baseline["scores"][name]), "baseline", baseline["assessed_on"])
            )
            continue
        try:
            metrics = evidence["metrics"]
            if name == "enforcement":
                metrics = expire_verified(metrics, evidence["measured_on"], today, max_age)
            score = FORMULAS[name](metrics, thresholds)
        except KeyError as missing:
            raise EvidenceError(f"{name}.json: missing metric {missing}") from missing
        except (TypeError, AttributeError) as error:
            raise EvidenceError(f"{name}.json: malformed metrics ({error})") from error
        dims.append(Dimension(name, weights[name], score, "measured", evidence["measured_on"]))
        measured[name] = evidence["metrics"]
    total = round(sum(d.weight * d.score for d in dims), 2)
    return Report(total=total, dimensions=dims, metrics=measured)


def check_gate(report: Report, thresholds: dict[str, Any], wave: int) -> Report:
    key = f"wave{wave}"
    gate = thresholds["gates"].get(key)
    if gate is None:
        raise EvidenceError(f"no gate defined for {key}")
    by_name = {d.name: d for d in report.dimensions}
    failures: list[str] = []
    for name in gate.get("must_measure", []):
        if by_name[name].source != "measured":
            failures.append(f"{name}: no fresh evidence (still on the baseline)")
    for name, minimum in gate.get("min_dimension", {}).items():
        if by_name[name].score < minimum:
            failures.append(f"{name}: {by_name[name].score:.1f} is below {minimum:.1f}")
    if "min_total" in gate and report.total < gate["min_total"]:
        failures.append(f"total: {report.total:.1f} is below {gate['min_total']:.1f}")
    # A release needs a recorded first block under the limit on each OS, whatever the score.
    seconds = report.metrics.get("install", {}).get("install_to_block_seconds", {})
    limit = thresholds["install"]["max_seconds"]
    for os_name in gate.get("install_each_os", []):
        if os_name not in seconds:
            failures.append(f"install: no recorded first block on {os_name}")
        elif seconds[os_name] >= limit:
            failures.append(f"install: the first block on {os_name} took {seconds[os_name]:g} s, not under {limit:g} s")
    report.gate = key
    report.gate_failures = failures
    report.gate_passed = not failures
    return report


def render_text(report: Report) -> str:
    lines = [f"Readiness score: {report.total:.1f} / 10", ""]
    lines.append(f"{'dimension':<18}{'weight':>8}{'score':>8}  source")
    for d in report.dimensions:
        lines.append(f"{d.name:<18}{d.weight:>8.2f}{d.score:>8.1f}  {d.source} ({d.detail})")
    if report.gate:
        lines.append("")
        lines.append(f"Gate {report.gate}: {'PASS' if report.gate_passed else 'FAIL'}")
        lines.extend(f"  - {failure}" for failure in report.gate_failures)
    return "\n".join(lines)


def render_markdown(report: Report) -> str:
    lines = [f"**Readiness score: {report.total:.1f} / 10**", "", "| Dimension | Weight | Score | Source |", "| --- | --- | --- | --- |"]
    for d in report.dimensions:
        lines.append(f"| {d.name} | {d.weight:.2f} | {d.score:.1f} | {d.source} ({d.detail}) |")
    if report.gate:
        lines.append("")
        lines.append(f"**Gate {report.gate}: {'PASS' if report.gate_passed else 'FAIL'}**")
        lines.extend(f"- {failure}" for failure in report.gate_failures)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wave", type=int, choices=[1, 2, 3, 4])
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--thresholds", type=Path, default=ROOT / "gates" / "thresholds.toml")
    parser.add_argument("--baseline", type=Path, default=ROOT / "gates" / "baseline.toml")
    parser.add_argument("--evidence-dir", type=Path, default=ROOT / "gates" / "evidence")
    parser.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    args = parser.parse_args(argv)
    try:
        thresholds = load_toml(args.thresholds)
        report = compute(thresholds, load_toml(args.baseline), args.evidence_dir, args.today)
        if args.wave:
            check_gate(report, thresholds, args.wave)
    except EvidenceError as error:
        print(f"readiness_score: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        payload = {
            "total": report.total,
            "dimensions": [d.__dict__ for d in report.dimensions],
            "gate": report.gate,
            "gate_passed": report.gate_passed,
            "gate_failures": report.gate_failures,
        }
        print(json.dumps(payload, indent=2))
    elif args.format == "markdown":
        print(render_markdown(report))
    else:
        print(render_text(report))
    return 1 if report.gate_passed is False else 0


if __name__ == "__main__":
    sys.exit(main())
