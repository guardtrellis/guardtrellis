#!/usr/bin/env python3
"""Write gates/evidence/code_quality.json from real results (scripts/readiness_score.py,
"code_quality" dimension).

Runs, on the checked-out commit, with the locked environment (`uv run --frozen`):

- the SDK suite (`sdk/`, as scripts/ci_full.sh runs it) and the platform and structure
  suites (`tests/platform`, `tests/structure`, as platform.yml runs them), each with
  `--junitxml` and the per-test record of plugin/gt_evidence_plugin.py, GT_REQUIRE_SPEC=1
  so nothing skips for a missing spec, and none of PYTEST_ADDOPTS, PYTEST_PLUGINS and the
  like (gt_evidence.UNSET_FOR_PYTEST), which could change what runs;
- mypy on the SDK and on the typed examples, as scripts/ci_full.sh runs it;
- `ruff check .` and `ruff format --check .` on the SDK.

Metrics:

- tests_passed / tests_failed: test cases passed, and failed or errored;
- typecheck_ok: every mypy run exited 0;
- lint_ok: both ruff runs exited 0;
- mutation_score: only with --mutation REPORT, a report of scripts/mutation/run.py that
  scripts/evidence/gt_mutation.py accepts: every mutant of the `[mutation]` targets, or
  exactly the documented sample, measured on this commit with a clean tree, each with a
  verdict. The details record the method, the sample's size and rule, and the score per
  target. Without --mutation the metric is left out (the formula then caps the score at 8).

The protocol (any breach writes nothing and exits 2):

- the checkout is clean, before and after; `commit` is its HEAD;
- pytest exits 0 or 1, its JUnit XML is whole and agrees with the record and the exit
  status, mypy and ruff exit 0 or 1;
- no test is deselected and no module skipped whole, and each run holds at least as many
  tests as gates/test_counts.json collects for its suites (a missing extra would skip
  whole modules);
- a test may skip (or carry an xfail mark) only if gates/test_counts.json lists it under
  its suite's `varies`, ALLOWED_SKIPS below names it, or within the suite's `skipped`;
- a mutation report, when given, is checked before anything runs.

A complete run writes the evidence, product failures included (failing tests, a type
error, a lint finding), and exits 0 when everything passed and 1 otherwise; the gate
scores it. Any earlier file at --out is removed (in gates/evidence/) or refused
(elsewhere) before anything runs, so a crashed or interrupted run leaves no evidence.

    python scripts/evidence/code_quality.py          # gates/evidence/code_quality.json
    python scripts/evidence/code_quality.py --mutation mutation.json
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402
import gt_mutation as gm  # noqa: E402

DIMENSION = "code_quality"
# mypy runs exactly as scripts/ci_full.sh's "Check lint, formatting, and types".
MYPY_RUNS = (
    ("mypy", ("mypy",), False),
    (
        "mypy-examples",
        (
            "mypy",
            "examples/retrieval_tools.py",
            "examples/policy_operations.py",
            "examples/decoded_query.py",
            "examples/decoded_contact.py",
            "examples/tool_result_handoff.py",
            "examples/cli_ci.py",
        ),
        False,
    ),
    (
        "mypy-provider-examples",
        ("mypy", "examples/openai_app.py", "examples/azure_openai_app.py", "examples/gemini_app.py"),
        False,
    ),
    ("mypy-observability-example", ("mypy", "examples/tool_result_metrics.py"), True),
)
RUFF_RUNS = (("ruff-check", ("ruff", "check", ".")), ("ruff-format", ("ruff", "format", "--check", ".")))
# Exit statuses that are a result: 0 clean, 1 findings. mypy 2 and ruff 2 are crashes or
# usage errors, not results.
TOOL_RESULT = (0, 1)
# Runtime skips the protocol allows beyond gates/test_counts.json's `varies`, by test
# function: how many of its cases may skip, and why. Linux, Python 3.11 to 3.14.
ALLOWED_SKIPS: dict[str, dict[str, tuple[int, str]]] = {
    "sdk": {
        "tests/test_documented_examples.py::test_a_real_token_with_example_or_x_appended_is_still_redacted": (
            3,
            "Stripe with a '-' or '_' suffix: the frozen 0.2.1 Stripe contract "
            "(test_stripe_rejects_a_separator_suffix)",
        ),
        "tests/hooks/test_hooks_audit_scan_errors.py::test_audit_never_blocks_an_event_of_the_wrong_shape": (
            1,
            "Copilot's camelCase payload names no event to contradict --event",
        ),
    },
    "platform": {
        "tests/platform/test_release_dry_run.py::test_with_real_pwsh_a_script_is_parsed_and_never_run": (
            1,
            "needs PowerShell 7; platform.yml runs it with GT_REQUIRE_TOOLS=1",
        ),
    },
    "structure": {},
}


@dataclass
class Suite:
    """One pytest run: its step, its reports, and the test_counts.json suites it runs."""

    step: ev.Step
    junit: Path
    record: Path
    suites: tuple[str, ...]


def _pytest(
    name: str, command: list[str], paths: list[str], cwd: Path, work: Path, suites: tuple[str, ...]
) -> Suite:
    junit, record = work / f"{name}.xml", work / f"{name}-record.json"
    argv = [*command, "-q", "-p", "no:cacheprovider", "-p", ev.PLUGIN, f"--junitxml={junit}", *paths]
    env = {"GT_REQUIRE_SPEC": "1", "PYTHONPATH": str(ev.PLUGIN_DIR), ev.RECORD_ENV: str(record)}
    return Suite(ev.Step(name, argv, cwd, env), junit, record, suites)


def plan(root: Path, uv: str, work: Path) -> tuple[list[Suite], list[ev.Step], list[ev.Step]]:
    sdk = root / "sdk"
    suites = [
        _pytest(
            "pytest-sdk",
            [uv, "run", "--frozen", "--group", "observability", "pytest"],
            [],
            sdk,
            work,
            ("sdk",),
        ),
        _pytest(
            "pytest-platform-structure",
            [uv, "run", "--frozen", "--project", "sdk", "python", "-m", "pytest"],
            ["tests/platform", "tests/structure"],
            root,
            work,
            ("platform", "structure"),
        ),
    ]
    mypy = [
        ev.Step(name, [uv, "run", "--frozen", *(["--group", "observability"] if obs else []), *args], sdk)
        for name, args, obs in MYPY_RUNS
    ]
    ruff = [ev.Step(name, [uv, "run", "--frozen", *args], sdk) for name, args in RUFF_RUNS]
    return suites, mypy, ruff


def check_suite(
    suite: Suite, status: int, counts: Mapping[str, Any]
) -> tuple[ev.JUnitCounts, dict[str, Any]]:
    """One pytest run against the protocol; its counts and details."""
    record, junit = ev.check_run(status, suite.record, suite.junit)
    baseline = sum(int(counts[name]["count"]) for name in suite.suites)
    if len(record.results) < baseline:
        raise ev.ProtocolViolation(
            f"{suite.step.name}: {len(record.results)} tests, but gates/test_counts.json collects "
            f"{baseline}: part of the suite did not run (a missing extra?)"
        )
    allowed: dict[str, int] = {}
    for name in suite.suites:
        for node in counts[name].get("varies", {}):
            function = node.split("[", 1)[0]  # skips are counted by function, not case
            allowed[function] = allowed.get(function, 0) + 1
        for node, (count, _reason) in ALLOWED_SKIPS.get(name, {}).items():
            allowed[node] = allowed.get(node, 0) + count
    spare = sum(int(counts[name].get("skipped", 0)) for name in suite.suites)
    skipped = ev.check_skips(record.results, allowed, spare)
    detail = {
        **suite.step.describe(),
        "exit_status": status,
        "baseline_tests": baseline,
        **junit.as_dict(),
        "skipped_or_xfail_marked": skipped,
        "tests_python": record.python,
    }
    return junit, detail


@dataclass
class Mutation:
    """A mutation report that gt_mutation.check_report accepted, and its score."""

    report: dict[str, Any]
    score: gm.Score
    min_score: float


def check_mutation(path: Path, head: str, thresholds: Mapping[str, Any]) -> Mutation:
    """The report at ``path`` if it measured ``head`` by the protocol; ProtocolViolation if not."""
    mutation = thresholds["mutation"]
    report = gm.load_report(path)
    result = gm.check_report(report, targets=list(mutation["targets"]), head=head)
    return Mutation(report, result, float(mutation["min_score"]))


def build(
    suites: list[tuple[Suite, int]],
    mypy: list[tuple[ev.Step, int]],
    ruff: list[tuple[ev.Step, int]],
    counts: Mapping[str, Any],
    mutation: Mutation | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Metrics and details from finished runs; ProtocolViolation if any is not a result."""
    total = ev.JUnitCounts()
    suite_details = []
    for suite, status in suites:
        junit, detail = check_suite(suite, status, counts)
        total.add(junit)
        suite_details.append(detail)
    for step, status in [*mypy, *ruff]:
        if status not in TOOL_RESULT:
            raise ev.IncompleteResult(f"{step.name} exited {status}: a crash or usage error, not a result")
    metrics = {
        "tests_passed": total.passed,
        "tests_failed": total.failed_or_errored,
        "typecheck_ok": all(status == 0 for _, status in mypy),
        "lint_ok": all(status == 0 for _, status in ruff),
    }
    if mutation is not None:
        metrics["mutation_score"] = round(mutation.score.overall, 4)
    details = {
        "definitions": {
            "tests_passed": "test cases that passed, summed over the suites' JUnit XML",
            "tests_failed": "test cases that failed or errored (setup, teardown or collection)",
            "typecheck_ok": "every mypy run exited 0",
            "lint_ok": "ruff check and ruff format --check exited 0",
            "mutation_score": (
                "detected / (mutants - equivalent) over the [mutation] targets, from a full mutmut "
                "run or the documented stratified sample (gt_mutation.py); see mutation"
                if mutation is not None
                else "not measured in this run (no --mutation report; the formula caps the score at 8.0)"
            ),
        },
        "suites": suite_details,
        "allowed_skips": {
            name: {node: {"count": count, "reason": reason} for node, (count, reason) in nodes.items()}
            for name, nodes in ALLOWED_SKIPS.items()
            if nodes
        },
        "typecheck": [{**step.describe(), "exit_status": status} for step, status in mypy],
        "lint": [{**step.describe(), "exit_status": status} for step, status in ruff],
        **ev.identity(suite_details[0]["tests_python"] if suite_details else ""),
    }
    if mutation is not None:
        details["mutation"] = gm.details(mutation.report, mutation.score, min_score=mutation.min_score)
    return metrics, details


def main(
    argv: list[str] | None = None,
    runner: Callable[[ev.Step], int] = ev.run_step,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=ev.EVIDENCE_DIR / f"{DIMENSION}.json",
        help="evidence JSON (default gates/evidence/code_quality.json), written only from a complete run",
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--uv", default=os.environ.get("UV") or shutil.which("uv") or "uv")
    parser.add_argument("--work", type=Path, help="where to make the run's report directory (default: temp)")
    parser.add_argument("--counts", type=Path, default=ev.TEST_COUNTS)
    parser.add_argument(
        "--mutation",
        type=Path,
        help="a scripts/mutation/run.py report of this commit: adds mutation_score (default: left out)",
    )
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    ev.reset_interrupt()
    root = args.root.resolve()
    try:
        ev.claim_output(args.out)
        sha = ev.checkout(root)
        counts = ev.load_test_counts(args.counts)
        mutation = None
        if args.mutation is not None:
            mutation = check_mutation(args.mutation, sha, ev.load_thresholds(args.thresholds))
        work = ev.work_dir(args.work, "gt-code-quality-")
        suites, mypy, ruff = plan(root, args.uv, work)
        ignored = ev.ignored_settings([s.step for s in suites])
        if ignored:
            print(f"code_quality: not passed to the measured runs: {', '.join(ignored)}", file=sys.stderr)
        ran_suites = [(suite, runner(suite.step)) for suite in suites]
        ran_mypy = [(step, runner(step)) for step in mypy]
        ran_ruff = [(step, runner(step)) for step in ruff]
        metrics, details = build(ran_suites, ran_mypy, ran_ruff, counts, mutation)
        if ev.checkout(root) != sha:
            raise ev.ProtocolViolation("HEAD moved during the run")
    except ev.ProtocolViolation as error:
        print(f"code_quality: {error}; no evidence written", file=sys.stderr)
        return 2
    # What failed in the product, for scripts/evidence/gate.py (no gate passes on it).
    details["product_failures"] = ev.metric_failures(DIMENSION, metrics)
    ev.write_json(args.out, ev.envelope(metrics, details, measured_on=ev.today(), sha=sha))
    print(f"code_quality: {metrics}")
    clean = metrics["tests_failed"] == 0 and metrics["typecheck_ok"] and metrics["lint_ok"]
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
