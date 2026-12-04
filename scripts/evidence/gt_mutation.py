"""Mutation-testing reports and the mutation_score they give the code_quality evidence.

scripts/mutation/run.py runs mutmut on exactly the `[mutation]` targets of
gates/thresholds.toml and writes a report; scripts/evidence/code_quality.py --mutation
reads it. This module is the protocol both follow: how a sample is drawn, which verdicts
count as detected, how the score is estimated, and what a report must hold before any
score is taken from it.

Two ways to measure:

- full: every mutant of the targets has a verdict (CI, `.github/workflows/mutation.yml`,
  sharded; the shards' reports are merged into one).
- sample: a deterministic sample, stratified per target file. With N mutants in all and
  N > SAMPLE_SIZE, file f (N_f mutants) gets its proportional share of SAMPLE_SIZE by the
  largest-remainder method (ties by path), raised to min(N_f, MIN_PER_FILE); its mutants
  are taken in the order of sha256("<seed>:<mutant name>"). With N <= SAMPLE_SIZE every
  mutant is taken. The sample therefore holds at least SAMPLE_SIZE mutants (or all), and
  anyone can recompute it from the population: a report whose sample differs is refused.

Verdicts are mutmut's (mutmut.stats.status_by_exit_code), plus "equivalent" for a
surviving mutant listed one by one, with its diff and a reason, in
scripts/mutation/equivalents.toml. Detected: killed, timeout, segfault (the test run
crashed) and caught by type check. Not detected: survived, no tests (nothing exercises
the mutated code) and suspicious. Not a result: not checked, interrupted, skipped; a
report holding any of them is incomplete. Equivalent mutants leave the denominator.

The score is the stratified ratio estimate: each file's mutants weigh N_f / n_f (n_f of
them measured), so

    score = sum_f w_f * detected_f / sum_f w_f * (n_f - equivalent_f)

which for a full run is detected / (mutants - equivalent). Per-target scores use the same
formula over that target's files.

Standard library only (tests/platform runs under a plain python3).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import gt_evidence as ev

REPORT_VERSION = 1
TOOL = "mutmut"
METHODS = ("full", "sample")
# The sample's protocol. Changing any of these changes every sample: a report names the
# values it used and is refused unless they are these.
SAMPLE_SEED = 20261204
SAMPLE_SIZE = 1000
MIN_PER_FILE = 10

DETECTED = frozenset({"killed", "timeout", "segfault", "caught by type check"})
UNDETECTED = frozenset({"survived", "no tests", "suspicious"})
EQUIVALENT = "equivalent"
INCOMPLETE = frozenset({"not checked", "check was interrupted by user", "skipped"})
VERDICTS = DETECTED | UNDETECTED | INCOMPLETE | {EQUIVALENT}

# A mutmut mutant name: module path, then x_<function> or xǁ<Class>ǁ<method>, then the
# mutant's number. Nothing else may appear in a report or in evidence.
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
SAFE_MUTANT = re.compile(
    rf"guardtrellis(?:\.{_IDENT})*\.(?:x_{_IDENT}|xǁ{_IDENT}ǁ{_IDENT})__mutmut_[1-9][0-9]*"
)
SAFE_SOURCE = re.compile(r"sdk/src/guardtrellis(?:/[A-Za-z0-9_]+)*/[A-Za-z0-9_]+\.py")
SAFE_TEST = re.compile(r"tests/[A-Za-z0-9_/]+\.py::[A-Za-z0-9_\[\]\-.]+")


# --- the sample ------------------------------------------------------------------------


def _order(seed: int, name: str) -> str:
    return hashlib.sha256(f"{seed}:{name}".encode()).hexdigest()


def allocation(counts: Mapping[str, int], *, size: int, min_per_file: int) -> dict[str, int]:
    """How many mutants each file contributes to a sample of ``size`` (see the module
    docstring); every file's count when there are no more than ``size`` in all."""
    total = sum(counts.values())
    if total <= size:
        return dict(counts)
    base = {f: size * n // total for f, n in counts.items()}
    remainder = {f: size * n % total for f, n in counts.items()}
    spare = size - sum(base.values())
    for f in sorted(counts, key=lambda f: (-remainder[f], f))[:spare]:
        base[f] += 1
    return {f: min(n, max(base[f], min_per_file)) for f, n in counts.items()}


def stratified_sample(
    population: Mapping[str, Sequence[str]],
    *,
    seed: int = SAMPLE_SEED,
    size: int = SAMPLE_SIZE,
    min_per_file: int = MIN_PER_FILE,
) -> dict[str, list[str]]:
    """The sample of ``population`` (file -> its mutants), file by file, names sorted."""
    quota = allocation(
        {f: len(names) for f, names in population.items()}, size=size, min_per_file=min_per_file
    )
    return {
        f: sorted(sorted(names, key=lambda name: _order(seed, name))[: quota[f]])
        for f, names in population.items()
    }


def shard(names: Iterable[str], index: int, count: int, *, seed: int = SAMPLE_SEED) -> list[str]:
    """Shard ``index`` of ``count``: every count-th name in the seeded order, so each shard
    gets a similar share of every file."""
    if not 0 <= index < count:
        raise ValueError(f"shard {index} of {count}")
    ordered = sorted(names, key=lambda name: _order(seed, name))
    return sorted(ordered[index::count])


def selection(report: Mapping[str, Any]) -> set[str]:
    """The mutants a complete report of this method and population must have a verdict for."""
    population = report["population"]
    if report["method"] == "full":
        return {name for names in population.values() for name in names}
    sample = report["sample"]
    chosen = stratified_sample(
        population, seed=sample["seed"], size=sample["size"], min_per_file=sample["min_per_file"]
    )
    return {name for names in chosen.values() for name in names}


# --- targets -----------------------------------------------------------------------------


def target_of(path: str, targets: Sequence[str]) -> str | None:
    """The `[mutation]` target a repo-relative source path belongs to."""
    for target in targets:
        if path == target or path.startswith(target.rstrip("/") + "/"):
            return target
    return None


# --- equivalent mutants --------------------------------------------------------------------


def diff_lines(diff: str) -> list[str]:
    """A mutant's change: the removed and added lines of its diff, stripped, without the
    file headers. Two diffs with the same change compare equal."""
    return [
        line[0] + line[1:].strip()
        for line in diff.splitlines()
        if line[:1] in "+-" and not line.startswith(("---", "+++"))
    ]


@dataclass(frozen=True)
class Equivalent:
    mutant: str
    change: tuple[str, ...]
    reason: str


def load_equivalents(path: Path) -> dict[str, Equivalent]:
    """scripts/mutation/equivalents.toml: one [[equivalent]] per mutant, each naming the
    mutant exactly (no patterns), its change (the diff's - and + lines) and its own reason."""
    import tomllib

    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ev.ProtocolViolation(f"{path.name}: unreadable ({error})") from None
    entries = data.get("equivalent", [])
    if set(data) - {"equivalent"} or not isinstance(entries, list):
        raise ev.ProtocolViolation(f"{path.name}: only [[equivalent]] entries are allowed")
    out: dict[str, Equivalent] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"mutant", "change", "reason"}:
            raise ev.ProtocolViolation(f"{path.name}: each entry has exactly mutant, change and reason")
        mutant, change, reason = entry["mutant"], entry["change"], entry["reason"]
        if not (isinstance(mutant, str) and SAFE_MUTANT.fullmatch(mutant)):
            raise ev.ProtocolViolation(f"{path.name}: {mutant!r} is not one mutant's exact name")
        if mutant in out:
            raise ev.ProtocolViolation(f"{path.name}: {mutant} is listed twice")
        lines = diff_lines(change) if isinstance(change, str) else []
        if not lines or not any(line.startswith("-") for line in lines):
            raise ev.ProtocolViolation(f"{path.name}: {mutant}: change must hold the diff's - and + lines")
        if not isinstance(reason, str) or len(reason.split()) < 5:
            raise ev.ProtocolViolation(f"{path.name}: {mutant}: give a reason of at least five words")
        out[mutant] = Equivalent(mutant, tuple(lines), reason.strip())
    return out


# --- the score -----------------------------------------------------------------------------


@dataclass
class Tally:
    population: int = 0
    measured: int = 0
    detected: int = 0
    undetected: int = 0
    equivalent: int = 0

    def add(self, other: Tally) -> None:
        self.population += other.population
        self.measured += other.measured
        self.detected += other.detected
        self.undetected += other.undetected
        self.equivalent += other.equivalent

    def as_dict(self) -> dict[str, int]:
        return {
            "population": self.population,
            "measured": self.measured,
            "detected": self.detected,
            "undetected": self.undetected,
            "equivalent": self.equivalent,
        }


@dataclass
class Score:
    overall: float
    standard_error: float
    targets: dict[str, float]
    tallies: dict[str, Tally]  # by file
    target_tallies: dict[str, Tally]
    by_verdict: dict[str, int] = field(default_factory=dict)


def _estimate(tallies: Iterable[Tally]) -> float | None:
    numerator = denominator = 0.0
    for t in tallies:
        if t.measured == 0:
            continue
        weight = t.population / t.measured
        numerator += weight * t.detected
        denominator += weight * (t.measured - t.equivalent)
    return None if denominator == 0 else numerator / denominator


def _standard_error(tallies: Iterable[Tally]) -> float:
    """Sampling error of the stratified estimate (0 for a full run): sum over files of
    W_f^2 p_f (1 - p_f) / n_f (1 - n_f / N_f), W_f the file's share of the mutants."""
    rows = [t for t in tallies if t.measured - t.equivalent > 0]
    total = sum(t.population for t in rows)
    variance = 0.0
    for t in rows:
        n = t.measured - t.equivalent
        p = t.detected / n
        variance += (t.population / total) ** 2 * p * (1 - p) / n * (1 - t.measured / t.population)
    return math.sqrt(variance)


def score(report: Mapping[str, Any]) -> Score:
    """The score of a report that check_report accepted (or a run's own, for display)."""
    targets: list[str] = list(report["targets"])
    verdicts: Mapping[str, str] = report["verdicts"]
    by_verdict: dict[str, int] = {}
    tallies: dict[str, Tally] = {}
    for path, names in report["population"].items():
        t = Tally(population=len(names))
        for name in names:
            verdict = verdicts.get(name)
            if verdict is None or verdict in INCOMPLETE:
                continue  # not measured (a protocol check refuses such a report)
            by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
            t.measured += 1
            if verdict in DETECTED:
                t.detected += 1
            elif verdict == EQUIVALENT:
                t.equivalent += 1
            else:
                t.undetected += 1
        tallies[path] = t
    target_tallies: dict[str, Tally] = {target: Tally() for target in targets}
    target_scores: dict[str, float] = {}
    for target in targets:
        files = [t for path, t in tallies.items() if target_of(path, targets) == target]
        for t in files:
            target_tallies[target].add(t)
        estimate = _estimate(files)
        if estimate is None:
            raise ev.IncompleteResult(f"no measurable mutant in {target}")
        target_scores[target] = estimate
    overall = _estimate(tallies.values())
    if overall is None:
        raise ev.IncompleteResult("no measurable mutant")
    return Score(
        overall,
        _standard_error(tallies.values()) if report["method"] == "sample" else 0.0,
        target_scores,
        tallies,
        target_tallies,
        dict(sorted(by_verdict.items())),
    )


# --- reports ---------------------------------------------------------------------------------


def load_report(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise ev.IncompleteResult(f"{path.name}: no mutation report")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ev.IncompleteResult(f"{path.name}: unreadable mutation report ({error})") from None
    if not isinstance(data, dict):
        raise ev.IncompleteResult(f"{path.name}: not a mutation report")
    return data


def check_report(report: Mapping[str, Any], *, targets: Sequence[str], head: str) -> Score:
    """The report's score, or ProtocolViolation unless it is one complete measurement of
    ``targets`` at ``head`` following this module's protocol."""
    if report.get("version") != REPORT_VERSION:
        raise ev.IncompleteResult("not a version 1 mutation report")
    tool = report.get("tool")
    if not (isinstance(tool, dict) and tool.get("name") == TOOL and isinstance(tool.get("version"), str)):
        raise ev.ProtocolViolation(f"the mutation report must come from {TOOL}")
    if not ev.VERSION.fullmatch(tool["version"]):
        raise ev.ProtocolViolation("the mutation report names no tool version")
    if report.get("commit") != head:
        raise ev.ProtocolViolation(
            f"the mutation report measured {str(report.get('commit'))[:12]}, not the checkout {head[:12]}"
        )
    if report.get("clean") is not True:
        raise ev.ProtocolViolation("the mutation report measured a tree with uncommitted changes")
    if report.get("targets") != list(targets):
        raise ev.ProtocolViolation(
            "the mutation report's targets differ from gates/thresholds.toml [mutation]"
        )
    method = report.get("method")
    if method not in METHODS:
        raise ev.ProtocolViolation(f"unknown mutation method {method!r}")
    if method == "sample" and report.get("sample") != {
        "seed": SAMPLE_SEED,
        "size": SAMPLE_SIZE,
        "min_per_file": MIN_PER_FILE,
    }:
        raise ev.ProtocolViolation("the mutation sample does not follow the documented protocol")
    if method == "full" and report.get("sample") is not None:
        raise ev.ProtocolViolation("a full mutation run has no sample")
    population = report.get("population")
    if not isinstance(population, dict) or not population:
        raise ev.IncompleteResult("the mutation report lists no mutants")
    seen: set[str] = set()
    for path, names in population.items():
        if not (isinstance(path, str) and SAFE_SOURCE.fullmatch(path)) or target_of(path, targets) is None:
            raise ev.ProtocolViolation("the mutation report mutates a file outside the targets")
        if not isinstance(names, list) or not all(
            isinstance(n, str) and SAFE_MUTANT.fullmatch(n) for n in names
        ):
            raise ev.IncompleteResult("the mutation report holds a malformed mutant name")
        if seen & set(names) or len(set(names)) != len(names):
            raise ev.IncompleteResult("the mutation report lists a mutant twice")
        seen |= set(names)
    for target in targets:
        if not any(target_of(path, targets) == target for path in population):
            raise ev.IncompleteResult(f"the mutation report has no mutant in {target}")
    verdicts = report.get("verdicts")
    if not isinstance(verdicts, dict):
        raise ev.IncompleteResult("the mutation report has no verdicts")
    expected = selection(report)
    if set(verdicts) != expected:
        missing, extra = len(expected - set(verdicts)), len(set(verdicts) - expected)
        raise ev.ProtocolViolation(
            f"the mutation report's verdicts are not its {method}: {missing} missing, {extra} not in it"
        )
    unknown = {v for v in verdicts.values() if v not in VERDICTS}
    if unknown:
        raise ev.IncompleteResult(f"unknown mutation verdicts: {sorted(map(str, unknown))}")
    unfinished = sum(1 for v in verdicts.values() if v in INCOMPLETE)
    if unfinished:
        raise ev.IncompleteResult(
            f"{unfinished} mutants have no verdict (not checked, interrupted or skipped)"
        )
    equivalents = report.get("equivalents")
    if not isinstance(equivalents, dict):
        raise ev.IncompleteResult("the mutation report has no equivalents table")
    marked = {name for name, v in verdicts.items() if v == EQUIVALENT}
    if marked != set(equivalents) or not all(
        isinstance(r, str) and len(r.split()) >= 5 for r in equivalents.values()
    ):
        raise ev.ProtocolViolation("each equivalent mutant needs its own entry and reason")
    deselected = report.get("deselected_tests")
    if not isinstance(deselected, dict) or not all(
        isinstance(node, str) and SAFE_TEST.fullmatch(node) and isinstance(reason, str) and reason
        for node, reason in deselected.items()
    ):
        raise ev.IncompleteResult("the mutation report must list its deselected tests with reasons")
    return score(report)


def details(report: Mapping[str, Any], result: Score, *, min_score: float) -> dict[str, Any]:
    """What the code_quality evidence records about the mutation run: counts, names of
    files and targets, and the protocol; never a diff or test output."""
    method = report["method"]
    run = report.get("run") if isinstance(report.get("run"), dict) else {}
    out: dict[str, Any] = {
        "tool": f"{TOOL} {report['tool']['version']}",
        "method": method,
        "score": round(result.overall, 4),
        "min_score": min_score,
        "meets_min_score": result.overall >= min_score,
        "targets": {
            target: {"score": round(result.targets[target], 4), **result.target_tallies[target].as_dict()}
            for target in report["targets"]
        },
        "files": {path: t.as_dict() for path, t in sorted(result.tallies.items())},
        "by_verdict": result.by_verdict,
        "equivalent_mutants": sorted(report["equivalents"]),
        "deselected_tests": dict(sorted(report["deselected_tests"].items())),
        "run_seconds": run.get("seconds") if isinstance(run.get("seconds"), (int, float)) else None,
        "shards": run.get("shards") if isinstance(run.get("shards"), int) else 1,
    }
    if method == "sample":
        population = sum(len(names) for names in report["population"].values())
        out["sample"] = {
            **report["sample"],
            "population": population,
            "measured": len(report["verdicts"]),
            "rule": (
                "stratified per target file: proportional shares of size by largest remainder, "
                "each raised to min(file's mutants, min_per_file); mutants in sha256(seed:name) order"
            ),
            "standard_error": round(result.standard_error, 4),
        }
    return out
