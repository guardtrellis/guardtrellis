#!/usr/bin/env python3
"""Write gates/evidence/code_quality.json from real results (scripts/readiness_score.py,
"code_quality" dimension).

Runs, from this checkout, with the locked environment (`uv run --frozen`):

- the SDK suite (`sdk/`, as scripts/ci_full.sh runs it) and the platform and structure
  suites (`tests/platform`, `tests/structure`, as platform.yml runs them), each with
  `--junitxml`, GT_REQUIRE_SPEC=1 so nothing skips for a missing spec;
- mypy on the SDK and on the typed examples, as scripts/ci_full.sh runs it;
- `ruff check .` and `ruff format --check .` on the SDK.

Metrics (mutation_score arrives in Wave 3 and is left out):

- tests_passed / tests_failed: test cases passed, and failed or errored, from the JUnit XML;
- typecheck_ok: every mypy run exited 0;
- lint_ok: both ruff runs exited 0.

Evidence is written only from complete results: pytest must exit 0 or 1 with JUnit XML
that is whole, agrees with itself and with that exit status, and holds as many test cases
as gates/test_counts.json collects for its suites (a run without an extra would skip whole
modules), and mypy and ruff must exit 0 (clean) or 1 (findings). Anything else (a crash,
an interrupt, a usage error, no tests collected, a missing or truncated report, a suite
short of its baseline) writes nothing, removes a stale file at --out, and exits 2. A
complete run that found failures writes evidence that says so and exits 1; the gate
scores it.

    python scripts/evidence/code_quality.py --out gates/evidence/code_quality.json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402

SPEC_ENV = {"GT_REQUIRE_SPEC": "1"}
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
# The suites in gates/test_counts.json each pytest step runs: its JUnit XML must hold that
# many test cases, or the run left part of a suite out (a missing extra skips a module).
SUITES_OF = {"pytest-sdk": ("sdk",), "pytest-platform-structure": ("platform", "structure")}
# Exit statuses that are a result: 0 clean, 1 findings. mypy 2 and ruff 2 are crashes or
# usage errors, not results.
TOOL_RESULT = (0, 1)


def plan(root: Path, uv: str, work: Path) -> tuple[list[tuple[ev.Step, Path]], list[ev.Step], list[ev.Step]]:
    sdk = root / "sdk"
    suites = [
        (
            ev.Step(
                "pytest-sdk",
                [
                    uv,
                    "run",
                    "--frozen",
                    "--group",
                    "observability",
                    "pytest",
                    "-q",
                    "-p",
                    "no:cacheprovider",
                    f"--junitxml={work / 'sdk.xml'}",
                ],
                sdk,
                SPEC_ENV,
            ),
            work / "sdk.xml",
        ),
        (
            ev.Step(
                "pytest-platform-structure",
                [
                    uv,
                    "run",
                    "--frozen",
                    "--project",
                    "sdk",
                    "python",
                    "-m",
                    "pytest",
                    "-q",
                    "-p",
                    "no:cacheprovider",
                    f"--junitxml={work / 'platform.xml'}",
                    "tests/platform",
                    "tests/structure",
                ],
                root,
                SPEC_ENV,
            ),
            work / "platform.xml",
        ),
    ]
    mypy = [
        ev.Step(name, [uv, "run", "--frozen", *(["--group", "observability"] if obs else []), *args], sdk)
        for name, args, obs in MYPY_RUNS
    ]
    ruff = [ev.Step(name, [uv, "run", "--frozen", *args], sdk) for name, args in RUFF_RUNS]
    return suites, mypy, ruff


def build(
    suites: list[tuple[ev.Step, int, Path]],
    mypy: list[tuple[ev.Step, int]],
    ruff: list[tuple[ev.Step, int]],
    tests_python: str = "",
    expected: dict[str, int] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Metrics and details from finished runs; IncompleteResult if any is not a result.
    ``expected``: the test cases each pytest step must report (from gates/test_counts.json)."""
    total = ev.JUnitCounts()
    suite_details = []
    for step, status, junit in suites:
        if status not in ev.PYTEST_COMPLETE:
            raise ev.IncompleteResult(f"{step.name}: pytest exited {status}, not a complete run")
        counts = ev.parse_junit(junit)
        if (status == 0) != (counts.failed_or_errored == 0):
            raise ev.IncompleteResult(
                f"{step.name}: pytest exited {status} but the JUnit XML has "
                f"{counts.failed_or_errored} failed or errored cases"
            )
        if expected is not None and counts.cases != expected.get(step.name):
            raise ev.IncompleteResult(
                f"{step.name}: {counts.cases} test cases, but gates/test_counts.json collects "
                f"{expected.get(step.name)}: part of the suite did not run (a missing extra?)"
            )
        total.add(counts)
        suite_details.append({**step.describe(), "exit_status": status, **counts.as_dict()})
    for step, status in [*mypy, *ruff]:
        if status not in TOOL_RESULT:
            raise ev.IncompleteResult(f"{step.name} exited {status}: a crash or usage error, not a result")
    metrics = {
        "tests_passed": total.passed,
        "tests_failed": total.failed_or_errored,
        "typecheck_ok": all(status == 0 for _, status in mypy),
        "lint_ok": all(status == 0 for _, status in ruff),
    }
    details = {
        "definitions": {
            "tests_passed": "test cases that passed, summed over the suites' JUnit XML",
            "tests_failed": "test cases that failed or errored (setup, teardown or collection)",
            "typecheck_ok": "every mypy run exited 0",
            "lint_ok": "ruff check and ruff format --check exited 0",
            "mutation_score": "not measured until Wave 3 (left out; the formula caps the score at 8.0)",
        },
        "suites": suite_details,
        "skipped_or_xfailed": total.skipped,
        "typecheck": [{**step.describe(), "exit_status": status} for step, status in mypy],
        "lint": [{**step.describe(), "exit_status": status} for step, status in ruff],
        **ev.identity(tests_python),
    }
    return metrics, details


def expected_cases(path: Path) -> dict[str, int]:
    try:
        suites = json.loads(path.read_text(encoding="utf-8"))["suites"]
        return {step: sum(int(suites[name]["count"]) for name in names) for step, names in SUITES_OF.items()}
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ev.IncompleteResult(f"{path.name}: cannot read the expected test counts ({error!r})") from None


def main(
    argv: list[str] | None = None,
    runner: Callable[[ev.Step], int] = ev.run_step,
    probe: Callable[[str, Path], str] = ev.tests_python,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out", type=Path, required=True, help="evidence JSON, written only from complete results"
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--uv", default=os.environ.get("UV") or shutil.which("uv") or "uv")
    parser.add_argument(
        "--work", type=Path, help="directory for the JUnit XML (default: a new temporary one)"
    )
    parser.add_argument("--counts", type=Path, default=ev.ROOT / "gates" / "test_counts.json")
    args = parser.parse_args(argv)
    work = args.work or Path(tempfile.mkdtemp(prefix="gt-code-quality-"))
    work.mkdir(parents=True, exist_ok=True)
    suites, mypy, ruff = plan(args.root.resolve(), args.uv, work)
    for _, junit in suites:
        ev.remove_stale(junit)
    try:
        expected = expected_cases(args.counts)
        ran_suites = [(step, runner(step), junit) for step, junit in suites]
        ran_mypy = [(step, runner(step)) for step in mypy]
        ran_ruff = [(step, runner(step)) for step in ruff]
        python = probe(args.uv, args.root.resolve() / "sdk")
        metrics, details = build(ran_suites, ran_mypy, ran_ruff, python, expected)
    except ev.IncompleteResult as error:
        ev.remove_stale(args.out)
        print(f"code_quality: {error}; no evidence written", file=sys.stderr)
        return 2
    evidence = ev.envelope(metrics, details, measured_on=ev.today(), sha=ev.commit(args.root))
    ev.write_json(args.out, evidence)
    print(f"code_quality: {metrics}")
    clean = metrics["tests_failed"] == 0 and metrics["typecheck_ok"] and metrics["lint_ok"]
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
