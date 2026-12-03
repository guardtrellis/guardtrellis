#!/usr/bin/env python3
"""Write gates/evidence/robustness.json from named suites that exercise each metric
(scripts/readiness_score.py, "robustness" dimension).

One pytest run over the SDK files below, with --junitxml and the per-test record of
plugin/gt_evidence_plugin.py, Hypothesis's fuzz targets at the gate's example count
(GT_FUZZ_EXAMPLES = [property_tests] min_examples, the gate's seed):

- large_input_ok: no test in the four categories (oversized, deep, over_cap, budget)
  failed, and every rule in them has at least one passing test;
- hosts_fail_closed / hosts_total: hosts_total is every host in thresholds.toml
  ([enforcement] hosts). A host counts when each required fail-closed test function
  passed for it at least once (malformed and oversized events, unreadable stdin, bad
  arguments, an engine exception, the internal deadline, an unsupported protocol, a
  crash or error, a too-deep event), no fail-closed test failed for it, and no
  host-independent fail-closed test failed;
- fuzz_ok: the fuzz targets (tests/test_fuzz_parsers.py) and the hostile-content tests
  passed (none failed, each file with a passing test), and every fuzz target ran at least
  min_examples valid examples on the gate's seed;
- property_tests_ok: the property suite (tests/test_engine_properties.py) passed, and
  every property ran derandomized: the gate's seed (@seed), no example database, and at
  least min_examples valid examples, as Hypothesis's own run statistics count them.

details names every rule, which test functions it matched and their outcome counts,
and each Hypothesis test's seed and example count. A rule that matches no test means
this definition is out of date: nothing is written, exit 3. A result that is missing or
partial (pytest interrupted or crashed, no record, outcomes missing, JUnit XML and the
record disagreeing) writes nothing, removes a stale file at --out, and exits 2. A
complete run writes the evidence, and exits 0 when every metric holds, 1 otherwise.

    python scripts/evidence/robustness.py --out gates/evidence/robustness.json
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402


@dataclass(frozen=True)
class Rule:
    """Tests in ``file`` whose function name fully matches ``functions`` (every test in
    the file when None)."""

    file: str
    functions: str | None = None

    def matches(self, result: ev.TestResult) -> bool:
        if result.file != self.file:
            return False
        return self.functions is None or re.fullmatch(self.functions, result.function) is not None

    def describe(self) -> str:
        return self.file if self.functions is None else f"{self.file}::{self.functions}"


HOOKS = "tests/hooks/"
LARGE_INPUT: dict[str, tuple[Rule, ...]] = {
    "oversized": (
        Rule(HOOKS + "test_hooks_fail_closed.py", "test_an_oversized_event_is_not_read_and_fails_closed"),
        Rule(
            HOOKS + "test_hooks_audit_scan_errors.py",
            "test_audit_warns_on_an_oversized_event_without_reading_it",
        ),
        Rule(
            HOOKS + "test_hook_output_writes.py",
            "test_a_large_answer_reaches_a_slow_nonblocking_reader_whole",
        ),
        Rule(
            HOOKS + "test_hooks_hostile_content.py",
            "test_review_s2_copilot_post_tool_use_over_16_mib_is_replaced_with_exit_0"
            "|test_review2_s3_a_5_mb_read_screenshot_passes_unredacted",
        ),
        Rule("tests/test_engine.py", "test_a_large_text_is_scanned_in_full"),
        Rule(
            "tests/test_guard.py",
            "test_transformation_size_limit|test_invalid_or_oversized_input_never_calls_scanner",
        ),
        Rule("tests/test_cli.py", "test_ingress_reads_at_most_byte_cap_plus_one"),
        Rule("tests/test_protocol.py", "test_responses_past_the_byte_limit_become_an_error"),
    ),
    "deep": (
        Rule(HOOKS + "test_hooks_depth.py"),
        Rule(
            HOOKS + "test_hooks_hostile_content.py",
            "test_review_b1_deep_nesting_fails_closed_in_the_hosts_own_shape",
        ),
        Rule(
            HOOKS + "test_hooks_audit_scan_errors.py",
            "test_audit_warns_on_far_too_deep_and_invalid_events_in_a_child",
        ),
        Rule("tests/test_json_tools.py", "test_depth_counts_containers_not_escaped_quotes_and_brackets"),
    ),
    "over_cap": (
        Rule(HOOKS + "test_hooks_over_cap.py"),
        Rule("tests/test_finding_cap.py"),
        Rule("tests/test_engine.py", r"test_\w*(past_the_cap|over_cap|capped)\w*"),
        Rule("tests/test_protocol.py", "test_capped_findings_fit_the_schema_with_a_marker"),
    ),
    "budget": (Rule("tests/test_engine.py", r"test_\w*budget\w*"),),
}
# Each host needs at least one passing test of every one of these.
FAIL_CLOSED_REQUIRED: tuple[Rule, ...] = (
    Rule(HOOKS + "test_hooks_fail_closed.py", "test_malformed_events_fail_closed_with_exit_2"),
    Rule(HOOKS + "test_hooks_fail_closed.py", "test_an_oversized_event_is_not_read_and_fails_closed"),
    Rule(HOOKS + "test_hooks_fail_closed.py", "test_unreadable_stdin_fails_closed"),
    Rule(HOOKS + "test_hooks_fail_closed.py", "test_bad_arguments_fail_closed_before_reading"),
    Rule(HOOKS + "test_hooks_fail_closed.py", "test_an_exception_inside_the_engine_fails_closed"),
    Rule(HOOKS + "test_hooks_fail_closed.py", "test_the_internal_deadline_answers_with_the_hosts_block"),
    Rule(
        HOOKS + "test_unsupported_protocol.py",
        "test_every_event_fails_closed_and_names_the_version_to_install",
    ),
    Rule(HOOKS + "test_host_failure_modes.py", "test_each_host_events_crash_error_and_timeout_outcome"),
    Rule(
        HOOKS + "test_hooks_depth.py",
        "test_every_host_fails_closed_on_a_deeper_event|test_a_deeper_tool_call_is_denied_as_event_too_deep",
    ),
)
# Tests that run one host's hook without a `host` parameter, and that host.
HOST_OF: dict[Rule, str] = {
    Rule(HOOKS + "test_hooks_depth.py", "test_a_deeper_tool_call_is_denied_as_event_too_deep"): "claude-code",
}
# Every test here must pass: a failure counts against its host, or every host if it has none.
FAIL_CLOSED_SUITE: tuple[Rule, ...] = (
    Rule(HOOKS + "test_hooks_fail_closed.py"),
    Rule(HOOKS + "test_unsupported_protocol.py"),
    Rule(HOOKS + "test_host_failure_modes.py"),
    Rule(
        HOOKS + "test_hooks_depth.py",
        "test_every_host_fails_closed_on_a_deeper_event|test_a_deeper_tool_call_is_denied_as_event_too_deep",
    ),
    Rule("tests/test_engine.py", "test_a_token_past_the_budget_fails_closed_on_every_host_event"),
)
FUZZ: dict[str, tuple[Rule, ...]] = {
    "fuzz_targets": (Rule("tests/test_fuzz_parsers.py"),),
    "hostile_content": (Rule(HOOKS + "test_hooks_hostile_content.py"),),
}
PROPERTY: dict[str, tuple[Rule, ...]] = {"properties": (Rule("tests/test_engine_properties.py"),)}


def all_rules() -> list[Rule]:
    rules: list[Rule] = []
    for group in (
        *LARGE_INPUT.values(),
        FAIL_CLOSED_REQUIRED,
        FAIL_CLOSED_SUITE,
        *FUZZ.values(),
        *PROPERTY.values(),
    ):
        rules.extend(group)
    return rules


def selection(rules: Iterable[Rule]) -> list[str]:
    """pytest arguments that run every rule's tests: a whole file when any rule needs it
    (a pattern), else each named function (with all its parameters)."""
    by_file: dict[str, set[str] | None] = {}
    for rule in rules:
        names = (
            None
            if rule.functions is None or not re.fullmatch(r"\w+(\|\w+)*", rule.functions)
            else set(rule.functions.split("|"))
        )
        if names is None or by_file.get(rule.file, set()) is None:
            by_file[rule.file] = None
        else:
            current = by_file.setdefault(rule.file, set())
            assert current is not None
            current.update(names)
    args: list[str] = []
    for file in sorted(by_file):
        names = by_file[file]
        args.extend([file] if names is None else [f"{file}::{name}" for name in sorted(names)])
    return args


# --- judging ---------------------------------------------------------------------------------


def _matched(rule: Rule, results: Sequence[ev.TestResult]) -> list[ev.TestResult]:
    found = [r for r in results if rule.matches(r)]
    if not found:
        raise ev.EvidenceDefinitionError(f"{rule.describe()} matched no test")
    return found


def _functions(found: Sequence[ev.TestResult]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for result in found:
        key = f"{result.file}::{result.function}"
        row = out.setdefault(key, {})
        row[result.outcome] = row.get(result.outcome, 0) + 1
    return dict(sorted(out.items()))


def _all_pass(found: Sequence[ev.TestResult]) -> bool:
    return (
        bool(found)
        and all(r.outcome not in ev.FAILING for r in found)
        and any(r.outcome == "passed" for r in found)
    )


def _union(rules: Iterable[Rule], results: Sequence[ev.TestResult]) -> list[ev.TestResult]:
    """Every test some rule matches, once each; EvidenceDefinitionError if a rule matches none."""
    found: dict[int, ev.TestResult] = {}
    for rule in rules:
        for result in _matched(rule, results):
            found[id(result)] = result
    return list(found.values())


def judge_categories(
    categories: dict[str, tuple[Rule, ...]], results: Sequence[ev.TestResult]
) -> tuple[bool, dict[str, Any]]:
    """Each category holds when none of its tests failed and every one of its rules has at
    least one passing test (a suite that only skipped exercised nothing)."""
    ok = True
    detail: dict[str, Any] = {}
    for name, rules in categories.items():
        tests = _union(rules, results)
        idle = [
            rule.describe()
            for rule in rules
            if not any(r.outcome == "passed" for r in _matched(rule, results))
        ]
        passed = _all_pass(tests) and not idle
        ok = ok and passed
        detail[name] = {
            "ok": passed,
            "rules": [rule.describe() for rule in rules],
            "rules_without_a_pass": idle,
            "counts": ev.tally(tests),
            "functions": _functions(tests),
        }
    return ok, detail


def _attributed(result: ev.TestResult) -> ev.TestResult:
    if result.host is None:
        for rule, host in HOST_OF.items():
            if rule.matches(result):
                return dataclasses.replace(result, host=host)
    return result


def judge_fail_closed(hosts: Sequence[str], results: Sequence[ev.TestResult]) -> tuple[int, dict[str, Any]]:
    tests = [_attributed(r) for r in _union((*FAIL_CLOSED_SUITE, *FAIL_CLOSED_REQUIRED), results)]
    unknown = sorted({r.host for r in tests if r.host is not None and r.host not in hosts})
    independent = [r for r in tests if r.host is None]
    independent_ok = all(r.outcome not in ev.FAILING for r in independent)
    per_host: dict[str, Any] = {}
    counted = 0
    for host in hosts:
        own = [r for r in tests if r.host == host]
        missing = [
            rule.describe()
            for rule in FAIL_CLOSED_REQUIRED
            if not any(rule.matches(r) and r.outcome == "passed" for r in own)
        ]
        failing = sum(1 for r in own if r.outcome in ev.FAILING)
        ok = independent_ok and not missing and failing == 0
        counted += ok
        per_host[host] = {"fail_closed": ok, "counts": ev.tally(own), "required_without_a_pass": missing}
    detail = {
        "source": "SDK hook fail-closed tests, per host (the E2E suite is not on this branch)",
        "hosts": per_host,
        "required_per_host": [rule.describe() for rule in FAIL_CLOSED_REQUIRED],
        "attributed_to_a_host": {rule.describe(): host for rule, host in HOST_OF.items()},
        "suite": [rule.describe() for rule in FAIL_CLOSED_SUITE],
        "host_independent": {"ok": independent_ok, "counts": ev.tally(independent)},
        "hosts_not_in_thresholds": unknown,
        "functions": _functions(tests),
    }
    return counted, detail


def _hypothesis_rows(
    found: Sequence[ev.TestResult], seed: int, minimum: int
) -> tuple[bool, list[dict[str, Any]]]:
    rows = []
    ok = True
    for result in found:
        if result.hypothesis is None:
            continue
        h = result.hypothesis
        valid = h.get("valid_examples")
        good = (
            result.outcome == "passed"
            and h.get("seed") == seed
            and h.get("database") is False
            and isinstance(h.get("max_examples"), int)
            and h["max_examples"] >= minimum
            and isinstance(valid, int)
            and valid >= minimum
        )
        ok = ok and good
        rows.append(
            {
                "test": f"{result.file}::{result.function}",
                "host": result.host,
                "outcome": result.outcome,
                "seed": h.get("seed"),
                "max_examples": h.get("max_examples"),
                "valid_examples": valid,
                "example_database": h.get("database"),
                "stopped_because": h.get("stopped_because"),
                "ok": good,
            }
        )
    return ok and bool(rows), rows


def judge_hypothesis(
    categories: dict[str, tuple[Rule, ...]], results: Sequence[ev.TestResult], seed: int, minimum: int
) -> tuple[bool, dict[str, Any]]:
    ok, detail = judge_categories(categories, results)
    found = _union([rule for rules in categories.values() for rule in rules], results)
    stats_ok, rows = _hypothesis_rows(found, seed, minimum)
    detail["hypothesis"] = {
        "ok": stats_ok,
        "seed": seed,
        "min_examples": minimum,
        "derandomized": "fixed seed (@seed), no example database: the same examples every run",
        "tests": rows,
    }
    return ok and stats_ok, detail


def build(
    results: Sequence[ev.TestResult], thresholds: dict[str, Any], tests_python: str = ""
) -> tuple[dict[str, Any], dict[str, Any]]:
    seed = thresholds["property_tests"]["seed"]
    minimum = thresholds["property_tests"]["min_examples"]
    hosts = list(thresholds["enforcement"]["hosts"])
    large_ok, large = judge_categories(LARGE_INPUT, results)
    fail_closed, closed = judge_fail_closed(hosts, results)
    fuzz_ok, fuzz = judge_hypothesis(FUZZ, results, seed, minimum)
    prop_ok, prop = judge_hypothesis(PROPERTY, results, seed, minimum)
    metrics = {
        "large_input_ok": large_ok,
        "hosts_fail_closed": fail_closed,
        "hosts_total": len(hosts),
        "fuzz_ok": fuzz_ok,
        "property_tests_ok": prop_ok,
    }
    details = {
        "large_input": large,
        "fail_closed": closed,
        "fuzz": fuzz,
        "property_tests": prop,
        "run": ev.tally(results),
        **ev.identity(tests_python),
    }
    return metrics, details


def plan(root: Path, uv: str, work: Path, thresholds: dict[str, Any]) -> ev.Step:
    sdk = root / "sdk"
    pythonpath = os.pathsep.join(p for p in (str(ev.PLUGIN_DIR), os.environ.get("PYTHONPATH", "")) if p)
    return ev.Step(
        "pytest-robustness",
        [
            uv,
            "run",
            "--frozen",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            ev.PLUGIN,
            f"--junitxml={work / 'robustness.xml'}",
            *selection(all_rules()),
        ],
        sdk,
        {
            ev.RECORD_ENV: str(work / "robustness-record.json"),
            "PYTHONPATH": pythonpath,
            "GT_REQUIRE_SPEC": "1",
            # The fuzz targets at the gate's count, on the gate's seed (thresholds.toml).
            "GT_FUZZ_EXAMPLES": str(thresholds["property_tests"]["min_examples"]),
        },
        unset=("GT_FUZZ_SEED", "HYPOTHESIS_PROFILE"),
    )


def collect(step: ev.Step, status: int, work: Path) -> tuple[list[ev.TestResult], str]:
    if status not in ev.PYTEST_COMPLETE:
        raise ev.IncompleteResult(f"pytest exited {status}, not a complete run")
    results, record = ev.read_record(work / "robustness-record.json")
    if record["exitstatus"] != status:
        raise ev.IncompleteResult("the record's exit status differs from pytest's")
    junit = ev.parse_junit(work / "robustness.xml")
    failing = sum(1 for r in results if r.outcome in ev.FAILING)
    if junit.cases != len(results) or junit.failed_or_errored != failing:
        raise ev.IncompleteResult("the JUnit XML and the per-test record disagree")
    python = record.get("python")
    return results, python if isinstance(python, str) and ev.VERSION.fullmatch(python) else ""


def main(argv: list[str] | None = None, runner: Callable[[ev.Step], int] = ev.run_step) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out", type=Path, required=True, help="evidence JSON, written only from complete results"
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--uv", default=os.environ.get("UV") or shutil.which("uv") or "uv")
    parser.add_argument(
        "--work", type=Path, help="directory for the run's reports (default: a new temporary one)"
    )
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS)
    args = parser.parse_args(argv)
    thresholds = ev.load_thresholds(args.thresholds)
    work = args.work or Path(tempfile.mkdtemp(prefix="gt-robustness-"))
    work.mkdir(parents=True, exist_ok=True)
    for name in ("robustness.xml", "robustness-record.json"):
        ev.remove_stale(work / name)
    step = plan(args.root.resolve(), args.uv, work, thresholds)
    try:
        results, python = collect(step, runner(step), work)
        metrics, details = build(results, thresholds, python)
    except ev.IncompleteResult as error:
        ev.remove_stale(args.out)
        print(f"robustness: {error}; no evidence written", file=sys.stderr)
        return 2
    except ev.EvidenceDefinitionError as error:
        ev.remove_stale(args.out)
        print(
            f"robustness: {error}; update scripts/evidence/robustness.py. No evidence written",
            file=sys.stderr,
        )
        return 3
    details["command"] = step.describe()["command"]
    evidence = ev.envelope(metrics, details, measured_on=ev.today(), sha=ev.commit(args.root))
    ev.write_json(args.out, evidence)
    print(f"robustness: {metrics}")
    holds = (
        metrics["large_input_ok"]
        and metrics["fuzz_ok"]
        and metrics["property_tests_ok"]
        and metrics["hosts_fail_closed"] == metrics["hosts_total"]
    )
    return 0 if holds else 1


if __name__ == "__main__":
    sys.exit(main())
