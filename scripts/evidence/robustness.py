#!/usr/bin/env python3
"""Write gates/evidence/robustness.json from named suites that exercise each metric
(scripts/readiness_score.py, "robustness" dimension).

One pytest run, on the checked-out commit, over the SDK files the rules below name, with
--junitxml and the per-test record of plugin/gt_evidence_plugin.py, none of
PYTEST_ADDOPTS, PYTEST_PLUGINS and the like (gt_evidence.UNSET_FOR_PYTEST), and the fuzz
targets at the gate's example count on the gate's seed (GT_FUZZ_EXAMPLES = thresholds.toml
[property_tests] min_examples).

Metrics, from product results (a test that failed or errored):

- large_input_ok: no test in the four categories (oversized, deep, over_cap, budget)
  failed;
- hosts_fail_closed / hosts_total: hosts_total is every host in HOSTS (thresholds.toml's
  [enforcement] hosts). A host counts when none of its fail-closed tests failed (malformed
  and oversized events, unreadable stdin, bad arguments, an engine exception, the internal
  deadline, an unsupported protocol, a crash or error, a too-deep event) and no
  host-independent fail-closed test failed;
- fuzz_ok: no fuzz target (tests/test_fuzz_parsers.py) and no hostile-content test failed;
- property_tests_ok: no test of the property suite (tests/test_engine_properties.py) failed.

The measurement's protocol; any breach writes nothing and exits 2 (3 when a rule matched
no test: this definition is out of date):

- the checkout is clean, before and after; `commit` is its HEAD;
- the run is complete (pytest exits 0 or 1, a whole record and JUnit XML that agree);
- no test was deselected and no module skipped whole, and no test skipped or carried an
  xfail mark unless ALLOWED_SKIPS names it;
- every rule matched a test, every host has a test of every required fail-closed
  function, and the Hypothesis tests are exactly FUZZ_TARGETS and PROPERTIES, each on the
  gate's seed with no example database and max_examples at least min_examples, and each
  that passed ran at least min_examples valid examples, as Hypothesis counts them.

A complete run writes the evidence, product failures included, and exits 0 when every
metric holds and 1 otherwise. Any earlier file at --out is removed (in gates/evidence/)
or refused (elsewhere) before anything runs, so a crashed or interrupted run leaves no
evidence. details names every rule, the test functions it matched and their outcomes,
and each Hypothesis test's seed and example count.

    python scripts/evidence/robustness.py            # gates/evidence/robustness.json
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import re
import shutil
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402

DIMENSION = "robustness"

# --- The measurement's fixed points, in one place. tests/platform/test_evidence.py reads the
# SDK's test files and fails when the suites gain or lose a host, a fuzz target or a property
# that this list does not name.
HOSTS = ("claude-code", "codex", "copilot", "cursor")
FUZZ_FILE = "tests/test_fuzz_parsers.py"
PROPERTY_FILE = "tests/test_engine_properties.py"
# (test function, the hosts it is parametrized over, or None when it takes no host)
FUZZ_TARGETS: tuple[tuple[str, tuple[str, ...] | None], ...] = (
    ("test_arbitrary_bytes_never_escape_and_fail_closed", HOSTS),
    ("test_mutated_host_events_never_escape_leak_or_fail_open", HOSTS),
    ("test_withheld_output_never_carries_the_event_back", ("claude-code", "codex", "cursor")),
    ("test_protocol_arbitrary_bytes_answer_or_refuse", None),
    ("test_protocol_mutated_requests_answer_or_refuse_without_leaking", None),
    ("test_the_client_parser_reads_or_refuses_any_response", None),
)
PROPERTIES: tuple[tuple[str, tuple[str, ...] | None], ...] = (
    ("test_a_secret_at_any_offset_is_found_once_and_never_leaks", None),
    ("test_a_word_character_against_a_token_never_lets_a_window_edge_make_one", None),
    ("test_several_secrets_and_pii_are_all_masked", None),
    ("test_every_match_is_reported_exactly_or_lies_in_the_unread_part", None),
)
# Skipped or xfail-marked tests the protocol allows in this run, by test function: how many,
# and why. None on Linux today.
ALLOWED_SKIPS: dict[str, tuple[int, str]] = {}


def hypothesis_rows(
    file: str, targets: Sequence[tuple[str, tuple[str, ...] | None]]
) -> set[tuple[str, str, str | None]]:
    """(file, function, host) for each Hypothesis test the run must hold."""
    return {(file, name, host) for name, hosts in targets for host in (hosts if hosts else (None,))}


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
        Rule("tests/test_protocol.py", "test_past_the_finding_cap_the_editor_hands_back_no_text"),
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
    "fuzz_targets": (Rule(FUZZ_FILE),),
    "hostile_content": (Rule(HOOKS + "test_hooks_hostile_content.py"),),
}
PROPERTY: dict[str, tuple[Rule, ...]] = {"properties": (Rule(PROPERTY_FILE),)}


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


def _union(rules: Iterable[Rule], results: Sequence[ev.TestResult]) -> list[ev.TestResult]:
    """Every test some rule matches, once each; EvidenceDefinitionError if a rule matches none."""
    found: dict[int, ev.TestResult] = {}
    for rule in rules:
        for result in _matched(rule, results):
            found[id(result)] = result
    return list(found.values())


def _functions(found: Sequence[ev.TestResult]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for result in found:
        row = out.setdefault(result.name, {})
        row[result.outcome] = row.get(result.outcome, 0) + 1
    return dict(sorted(out.items()))


def _failing(found: Sequence[ev.TestResult]) -> int:
    return sum(1 for r in found if r.outcome in ev.FAILING)


def judge_categories(
    categories: dict[str, tuple[Rule, ...]], results: Sequence[ev.TestResult]
) -> tuple[bool, dict[str, Any]]:
    """Each category holds when none of its tests failed."""
    ok = True
    detail: dict[str, Any] = {}
    for name, rules in categories.items():
        tests = _union(rules, results)
        holds = _failing(tests) == 0
        ok = ok and holds
        detail[name] = {
            "ok": holds,
            "rules": [rule.describe() for rule in rules],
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
    if unknown:
        raise ev.EvidenceDefinitionError(f"fail-closed tests name hosts HOSTS does not: {unknown}")
    independent = [r for r in tests if r.host is None]
    independent_ok = _failing(independent) == 0
    per_host: dict[str, Any] = {}
    counted = 0
    for host in hosts:
        own = [r for r in tests if r.host == host]
        missing = [rule.describe() for rule in FAIL_CLOSED_REQUIRED if not any(rule.matches(r) for r in own)]
        if missing:
            raise ev.ProtocolViolation(f"{host} has no test of: {', '.join(missing)}")
        ok = independent_ok and _failing(own) == 0
        counted += ok
        per_host[host] = {"fail_closed": ok, "counts": ev.tally(own)}
    detail = {
        "source": "SDK hook fail-closed tests, per host (the E2E suite is not on this branch)",
        "hosts": per_host,
        "required_per_host": [rule.describe() for rule in FAIL_CLOSED_REQUIRED],
        "attributed_to_a_host": {rule.describe(): host for rule, host in HOST_OF.items()},
        "suite": [rule.describe() for rule in FAIL_CLOSED_SUITE],
        "host_independent": {"ok": independent_ok, "counts": ev.tally(independent)},
        "functions": _functions(tests),
    }
    return counted, detail


def check_hypothesis(
    results: Sequence[ev.TestResult], expected: set[tuple[str, str, str | None]], seed: int, minimum: int
) -> list[dict[str, Any]]:
    """The Hypothesis tests of ``expected``'s files against the protocol; their rows.
    ProtocolViolation for a missing or unexpected test, another seed, an example database,
    max_examples under the minimum, or a passing test that ran fewer valid examples."""
    files = {file for file, _, _ in expected}
    found = {(r.file, r.function, r.host): r for r in results if r.file in files and r.hypothesis is not None}
    missing, extra = sorted(expected - set(found), key=str), sorted(set(found) - expected, key=str)
    if missing or extra:
        raise ev.ProtocolViolation(
            f"Hypothesis tests differ from the expected list: missing {missing}, unexpected {extra}"
        )
    rows = []
    for key in sorted(expected, key=str):
        result = found[key]
        h = result.hypothesis or {}
        valid, most = h.get("valid_examples"), h.get("max_examples")
        problems = []
        if h.get("seed") != seed:
            problems.append(f"seed {h.get('seed')!r}, not {seed}")
        if h.get("database") is not False:
            problems.append("an example database")
        if not (isinstance(most, int) and most >= minimum):
            problems.append(f"max_examples {most!r} under {minimum}")
        if result.outcome == "passed" and not (isinstance(valid, int) and valid >= minimum):
            problems.append(f"{valid!r} valid examples, under {minimum}")
        if problems:
            raise ev.ProtocolViolation(f"{result.name} ({result.host or 'no host'}): {'; '.join(problems)}")
        rows.append(
            {
                "test": result.name,
                "host": result.host,
                "outcome": result.outcome,
                "seed": h.get("seed"),
                "max_examples": most,
                "valid_examples": valid,
                "example_database": h.get("database"),
                "stopped_because": h.get("stopped_because"),
            }
        )
    return rows


def judge_hypothesis(
    categories: dict[str, tuple[Rule, ...]],
    results: Sequence[ev.TestResult],
    expected: set[tuple[str, str, str | None]],
    seed: int,
    minimum: int,
) -> tuple[bool, dict[str, Any]]:
    rows = check_hypothesis(results, expected, seed, minimum)
    ok, detail = judge_categories(categories, results)
    detail["hypothesis"] = {
        "seed": seed,
        "min_examples": minimum,
        "derandomized": "fixed seed (@seed), no example database: the same examples every run",
        "tests": rows,
    }
    return ok, detail


def build(record: ev.Record, thresholds: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Metrics and details from a complete run; ProtocolViolation if it broke the protocol."""
    results = record.results
    seed = thresholds["property_tests"]["seed"]
    minimum = thresholds["property_tests"]["min_examples"]
    hosts = list(thresholds["enforcement"]["hosts"])
    if tuple(hosts) != HOSTS:
        raise ev.EvidenceDefinitionError(f"thresholds.toml's hosts {hosts} are not HOSTS {list(HOSTS)}")
    skipped = ev.check_skips(results, {name: count for name, (count, _) in ALLOWED_SKIPS.items()})
    large_ok, large = judge_categories(LARGE_INPUT, results)
    fail_closed, closed = judge_fail_closed(hosts, results)
    fuzz_ok, fuzz = judge_hypothesis(FUZZ, results, hypothesis_rows(FUZZ_FILE, FUZZ_TARGETS), seed, minimum)
    prop_ok, prop = judge_hypothesis(
        PROPERTY, results, hypothesis_rows(PROPERTY_FILE, PROPERTIES), seed, minimum
    )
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
        "skipped_or_xfail_marked": skipped,
        "allowed_skips": {
            name: {"count": count, "reason": reason} for name, (count, reason) in ALLOWED_SKIPS.items()
        },
        **ev.identity(record.python),
    }
    return metrics, details


def measured_files() -> list[str]:
    """Every SDK test file a metric reads (sdk/-relative)."""
    return sorted({rule.file for rule in all_rules()})


def plan(root: Path, uv: str, work: Path, thresholds: dict[str, Any]) -> ev.Step:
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
        root / "sdk",
        {
            ev.RECORD_ENV: str(work / "robustness-record.json"),
            "PYTHONPATH": str(ev.PLUGIN_DIR),
            "GT_REQUIRE_SPEC": "1",
            # The fuzz targets at the gate's count, on the gate's seed (thresholds.toml).
            "GT_FUZZ_EXAMPLES": str(thresholds["property_tests"]["min_examples"]),
        },
    )


def main(argv: list[str] | None = None, runner: Callable[[ev.Step], int] = ev.run_step) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=ev.EVIDENCE_DIR / f"{DIMENSION}.json",
        help="evidence JSON (default gates/evidence/robustness.json), written only from a complete run",
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--uv", default=os.environ.get("UV") or shutil.which("uv") or "uv")
    parser.add_argument("--work", type=Path, help="where to make the run's report directory (default: temp)")
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS)
    args = parser.parse_args(argv)
    ev.reset_interrupt()
    root = args.root.resolve()
    try:
        ev.claim_output(args.out)
        sha = ev.checkout(root)
        thresholds = ev.load_thresholds(args.thresholds)
        work = ev.work_dir(args.work, "gt-robustness-")
        step = plan(root, args.uv, work, thresholds)
        ignored = ev.ignored_settings([step])
        if ignored:
            print(f"robustness: not passed to the measured run: {', '.join(ignored)}", file=sys.stderr)
        record, _ = ev.check_run(runner(step), work / "robustness-record.json", work / "robustness.xml")
        metrics, details = build(record, thresholds)
        if ev.checkout(root) != sha:
            raise ev.ProtocolViolation("HEAD moved during the run")
    except ev.EvidenceDefinitionError as error:
        print(
            f"robustness: {error}; update scripts/evidence/robustness.py. No evidence written",
            file=sys.stderr,
        )
        return 3
    except ev.ProtocolViolation as error:
        print(f"robustness: {error}; no evidence written", file=sys.stderr)
        return 2
    details["command"] = step.describe()["command"]
    # What failed in the product, for scripts/evidence/gate.py (no gate passes on it).
    details["product_failures"] = ev.metric_failures(DIMENSION, metrics)
    ev.write_json(args.out, ev.envelope(metrics, details, measured_on=ev.today(), sha=sha))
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
