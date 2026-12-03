"""scripts/evidence/: the Wave 1 gate's evidence comes only from complete, real results.

The scripts are fed fake runs (a runner that leaves JUnit XML and a per-test record in
``tmp_path``), and the pytest plugin runs for real on small suites written to
``tmp_path``. Each guard is proved on a planted violation: a partial or missing result
writes nothing and removes a stale file; a failing suite lowers its own metric; a
credential planted in test names, parameters, output and failure messages never reaches
the evidence. Nothing is written outside ``tmp_path``.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import platform
import random
import string
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "scripts" / "evidence"
sys.path.insert(0, str(EVIDENCE))
import gt_evidence as ev  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


cq = _load("gt_evidence_code_quality", EVIDENCE / "code_quality.py")
rb = _load("gt_evidence_robustness", EVIDENCE / "robustness.py")
plugin = _load("gt_evidence_plugin_under_test", EVIDENCE / "plugin" / "gt_evidence_plugin.py")
rs = _load("readiness_score", ROOT / "scripts" / "readiness_score.py")

THRESHOLDS = ev.load_thresholds()
SEED = THRESHOLDS["property_tests"]["seed"]
MIN = THRESHOLDS["property_tests"]["min_examples"]
HOSTS = list(THRESHOLDS["enforcement"]["hosts"])
# A credential-shaped value made at run time; no file holds one.
PLANTED = "ghp_" + "".join(
    random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(36)
)


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    monkeypatch.setattr(ev, "commit", lambda root=ev.ROOT: "0123abc")
    monkeypatch.delenv("GITHUB_SHA", raising=False)


# --- JUnit XML ---------------------------------------------------------------------------


def junit(cases: list[tuple[str, str]], *, declared: dict[str, int] | None = None) -> str:
    """JUnit XML as pytest writes it; each case is (name, outcome). Failure messages and
    names carry the planted value, which must never be read into evidence."""
    body = []
    counts = {"failure": 0, "error": 0, "skipped": 0}
    for name, outcome in cases:
        child = {"failed": "failure", "error": "error", "skipped": "skipped"}.get(outcome)
        inner = ""
        if child:
            counts[child] += 1
            inner = f'<{child} message="assert {PLANTED}">{PLANTED}</{child}>'
        body.append(
            f'<testcase classname="tests.test_x" name="{name}[{PLANTED}]" time="0.1">{inner}</testcase>'
        )
    attrs = {
        "tests": len(cases),
        "failures": counts["failure"],
        "errors": counts["error"],
        "skipped": counts["skipped"],
    }
    attrs.update(declared or {})
    head = " ".join(f'{k}="{v}"' for k, v in attrs.items())
    suite = f'<testsuite name="pytest" {head}>{"".join(body)}</testsuite>'
    return f'<?xml version="1.0" encoding="utf-8"?><testsuites>{suite}</testsuites>'


def test_junit_counts_each_outcome(tmp_path):
    path = tmp_path / "r.xml"
    path.write_text(
        junit([("a", "passed"), ("b", "failed"), ("c", "error"), ("d", "skipped"), ("e", "passed")])
    )
    counts = ev.parse_junit(path)
    assert counts.as_dict() == {"cases": 5, "passed": 2, "failed_or_errored": 2, "skipped_or_xfailed": 1}


@pytest.mark.parametrize(
    "text",
    [
        "",
        junit([("a", "passed")])[:-40],  # cut short
        "<testsuites></testsuites>",
        junit([]),
        junit([("a", "failed")], declared={"failures": 0}),
        junit([("a", "passed"), ("b", "skipped")], declared={"skipped": 0}),
        junit([("a", "passed")], declared={"tests": 7}),
        "<html><body>not junit</body></html>",
    ],
    ids=[
        "empty",
        "truncated",
        "no-suite",
        "no-cases",
        "failures-hidden",
        "skips-hidden",
        "count-off",
        "not-junit",
    ],
)
def test_partial_or_inconsistent_junit_is_not_a_result(tmp_path, text):
    path = tmp_path / "r.xml"
    path.write_text(text)
    with pytest.raises(ev.IncompleteResult):
        ev.parse_junit(path)


def test_missing_or_linked_junit_is_not_a_result(tmp_path):
    with pytest.raises(ev.IncompleteResult):
        ev.parse_junit(tmp_path / "absent.xml")
    real = tmp_path / "real.xml"
    real.write_text(junit([("a", "passed")]))
    (tmp_path / "link.xml").symlink_to(real)
    with pytest.raises(ev.IncompleteResult):
        ev.parse_junit(tmp_path / "link.xml")


# --- writing -------------------------------------------------------------------------------


def test_evidence_is_never_written_through_a_link(tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text("keep")
    link = tmp_path / "out.json"
    link.symlink_to(target)
    with pytest.raises(OSError, match="symbolic link"):
        ev.write_json(link, {"a": 1})
    assert target.read_text() == "keep"
    ev.remove_stale(link)  # a link is never ours to remove
    assert link.is_symlink() and target.read_text() == "keep"


# --- code_quality -----------------------------------------------------------------------------


def fake_code_quality(
    *,
    sdk: str | None = None,
    platform: str | None = None,
    statuses: dict[str, int] | None = None,
):
    """A runner: pytest steps leave the given JUnit XML (None: none) and exit with the
    status in ``statuses``; mypy and ruff exit with theirs (default 0)."""
    statuses = statuses or {}
    texts = {"pytest-sdk": sdk, "pytest-platform-structure": platform}
    ran: list[str] = []

    def runner(step: ev.Step) -> int:
        ran.append(step.name)
        if step.name in texts:
            junit_arg = next(a for a in step.argv if a.startswith("--junitxml="))
            text = texts[step.name]
            if text is not None:
                Path(junit_arg.split("=", 1)[1]).write_text(text)
            default = 1 if text is not None and "<failure" in text or text and "<error" in text else 0
            return statuses.get(step.name, default)
        return statuses.get(step.name, 0)

    runner.ran = ran  # type: ignore[attr-defined]
    return runner


GOOD_SDK = junit([("a", "passed"), ("b", "passed"), ("c", "skipped")])
GOOD_PLATFORM = junit([("p", "passed")])


def run_cq(tmp_path, runner, sdk_cases: int = 3) -> tuple[int, Path]:
    out = tmp_path / "evidence" / "code_quality.json"
    counts = tmp_path / "test_counts.json"
    suites = {"sdk": {"count": sdk_cases}, "platform": {"count": 1}, "structure": {"count": 0}}
    counts.write_text(json.dumps({"suites": suites}))
    argv = ["--out", str(out), "--work", str(tmp_path / "work"), "--uv", "uv", "--counts", str(counts)]
    code = cq.main(argv, runner=runner, probe=lambda uv, sdk: "3.12.13")
    return code, out


def test_complete_clean_results_write_code_quality_evidence(tmp_path, capsys):
    runner = fake_code_quality(sdk=GOOD_SDK, platform=GOOD_PLATFORM)
    code, out = run_cq(tmp_path, runner)
    assert code == 0
    data = json.loads(out.read_text())
    assert data["metrics"] == {"tests_passed": 3, "tests_failed": 0, "typecheck_ok": True, "lint_ok": True}
    assert data["commit"] == "0123abc" and data["measured_on"] == ev.today().isoformat()
    assert "mutation_score" not in data["metrics"]
    assert data["details"]["tests_python"] == "3.12.13"  # the suites' interpreter, not ours
    assert [s["name"] for s in data["details"]["typecheck"]] == [name for name, _, _ in cq.MYPY_RUNS]
    assert runner.ran == [
        "pytest-sdk",
        "pytest-platform-structure",
        *[n for n, _, _ in cq.MYPY_RUNS],
        "ruff-check",
        "ruff-format",
    ]
    # The gate reads it: tests, types and lint pass; no mutation score yet, so 8.0.
    report = rs.compute(THRESHOLDS, rs.load_toml(ROOT / "gates" / "baseline.toml"), out.parent, ev.today())
    assert next(d for d in report.dimensions if d.name == "code_quality").score == 8.0


@pytest.mark.parametrize(
    ("change", "metrics"),
    [
        (
            {"sdk": junit([("a", "passed"), ("b", "failed"), ("c", "error")])},
            {"tests_passed": 2, "tests_failed": 2},
        ),
        ({"statuses": {"mypy-examples": 1}}, {"typecheck_ok": False}),
        ({"statuses": {"ruff-format": 1}}, {"lint_ok": False}),
    ],
    ids=["failing-tests", "type-errors", "unformatted"],
)
def test_findings_are_written_as_measured_and_exit_1(tmp_path, change, metrics):
    args = {"sdk": GOOD_SDK, "platform": GOOD_PLATFORM, **change}
    code, out = run_cq(tmp_path, fake_code_quality(**args))
    assert code == 1
    data = json.loads(out.read_text())["metrics"]
    assert {k: data[k] for k in metrics} == metrics


@pytest.mark.parametrize(
    "args",
    [
        {"sdk": None, "platform": GOOD_PLATFORM},  # no JUnit XML
        {"sdk": GOOD_SDK[:-30], "platform": GOOD_PLATFORM},  # cut short
        {"sdk": GOOD_SDK, "platform": GOOD_PLATFORM, "statuses": {"pytest-sdk": 2}},  # interrupted
        {
            "sdk": junit([("a", "failed")]),
            "platform": GOOD_PLATFORM,
            "statuses": {"pytest-sdk": 2},
        },  # after a failure
        {
            "sdk": GOOD_SDK,
            "platform": GOOD_PLATFORM,
            "statuses": {"pytest-platform-structure": 5},
        },  # none collected
        {"sdk": GOOD_SDK, "platform": GOOD_PLATFORM, "statuses": {"pytest-sdk": 1}},  # exit 1, clean XML
        {
            "sdk": junit([("a", "failed")]),
            "platform": GOOD_PLATFORM,
            "statuses": {"pytest-sdk": 0},
        },  # exit 0, failure
        {"sdk": GOOD_SDK, "platform": GOOD_PLATFORM, "statuses": {"mypy": 2}},  # mypy crashed
        {"sdk": GOOD_SDK, "platform": GOOD_PLATFORM, "statuses": {"ruff-check": 2}},  # ruff crashed
        {"sdk": GOOD_SDK, "platform": GOOD_PLATFORM, "statuses": {"ruff-check": -9}},  # killed
    ],
    ids=[
        "missing",
        "truncated",
        "interrupted",
        "interrupted-after-a-failure",
        "no-tests",
        "status-without-failures",
        "failures-without-status",
        "mypy-crash",
        "ruff-crash",
        "killed",
    ],
)
def test_a_partial_result_writes_nothing_and_removes_stale_evidence(tmp_path, capsys, args):
    out = tmp_path / "evidence" / "code_quality.json"
    out.parent.mkdir()
    out.write_text('{"measured_on": "2026-12-01", "metrics": {"tests_passed": 1}}')
    code, _ = run_cq(tmp_path, fake_code_quality(**args))
    assert code == 2
    assert not out.exists()
    assert "no evidence written" in capsys.readouterr().err


def test_a_suite_with_fewer_cases_than_its_baseline_writes_nothing(tmp_path, capsys):
    # A module skipped at import (a missing extra) leaves tests out of an otherwise clean run.
    code, out = run_cq(tmp_path, fake_code_quality(sdk=GOOD_SDK, platform=GOOD_PLATFORM), sdk_cases=6439)
    assert code == 2 and not out.exists()
    assert "part of the suite did not run" in capsys.readouterr().err


def test_unreadable_baseline_counts_write_nothing_before_running(tmp_path):
    runner = fake_code_quality(sdk=GOOD_SDK, platform=GOOD_PLATFORM)
    out = tmp_path / "code_quality.json"
    argv = ["--out", str(out), "--work", str(tmp_path / "w"), "--counts", str(tmp_path / "absent.json")]
    assert cq.main(argv, runner=runner, probe=lambda uv, sdk: "") == 2
    assert runner.ran == [] and not out.exists()


def test_the_baseline_names_the_suites_each_step_runs():
    expected = cq.expected_cases(ROOT / "gates" / "test_counts.json")
    counts = json.loads((ROOT / "gates" / "test_counts.json").read_text())["suites"]
    assert expected == {
        "pytest-sdk": counts["sdk"]["count"],
        "pytest-platform-structure": counts["platform"]["count"] + counts["structure"]["count"],
    }


def test_stale_junit_from_an_earlier_run_is_not_read(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "sdk.xml").write_text(GOOD_SDK)  # left by an earlier run; this run writes none
    code, out = run_cq(tmp_path, fake_code_quality(sdk=None, platform=GOOD_PLATFORM))
    assert code == 2 and not out.exists()


def test_code_quality_runs_the_ci_commands():
    suites, mypy, ruff = cq.plan(ROOT, "uv", Path("/nonexistent-work"))
    sdk_step = suites[0][0]
    assert sdk_step.argv[:6] == ["uv", "run", "--frozen", "--group", "observability", "pytest"]
    assert sdk_step.cwd == ROOT / "sdk" and sdk_step.env["GT_REQUIRE_SPEC"] == "1"
    assert suites[1][0].argv[-2:] == ["tests/platform", "tests/structure"]
    ci_full = (ROOT / "scripts" / "ci_full.sh").read_text()
    for step in mypy + ruff:
        assert " ".join(step.argv[1:]) in ci_full, step.argv  # exactly what CI runs


# --- robustness: the per-test record --------------------------------------------------------


def row(
    file: str, function: str, outcome: str = "passed", host: str | None = None, **hyp: Any
) -> dict[str, Any]:
    out: dict[str, Any] = {"file": file, "function": function, "outcome": outcome, "host": host}
    if hyp:
        out["hypothesis"] = {
            "seed": SEED,
            "max_examples": MIN,
            "derandomize": False,
            "database": False,
            "valid_examples": MIN,
            "stopped_because": f"settings.max_examples={MIN}",
            **hyp,
        }
    return out


REGEX_NAMES = {
    r"test_\w*budget\w*": ["test_a_budget_case"],
    r"test_\w*(past_the_cap|over_cap|capped)\w*": ["test_past_the_cap_case"],
}


def good_rows() -> list[dict[str, Any]]:
    """A record every rule in robustness.py is satisfied by: each function per host, a
    host-independent fail-closed test, and Hypothesis statistics where the gate needs them."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for rule in rb.all_rules():
        if rule.functions is None:
            names = ["test_whole_file_case"]
        elif rule.functions in REGEX_NAMES:
            names = REGEX_NAMES[rule.functions]
        else:
            names = rule.functions.split("|")
        for name in names:
            if (rule.file, name) in seen:
                continue
            seen.add((rule.file, name))
            hyp = rule.file in ("tests/test_fuzz_parsers.py", "tests/test_engine_properties.py")
            for host in HOSTS:
                rows.append(row(rule.file, name, host=host, **({"seed": SEED} if hyp else {})))
    rows.append(
        row("tests/hooks/test_hooks_fail_closed.py", "test_an_unknown_host_blocks_generically_with_exit_2")
    )
    rows.append(row("tests/test_engine_properties.py", "test_not_a_property"))
    return rows


def results(rows: list[dict[str, Any]]) -> list[ev.TestResult]:
    return [
        ev.TestResult(r["file"], r["function"], r["outcome"], r["host"], r.get("hypothesis")) for r in rows
    ]


def test_a_record_that_meets_every_rule_scores_ten(tmp_path):
    metrics, details = rb.build(results(good_rows()), THRESHOLDS)
    assert metrics == {
        "large_input_ok": True,
        "hosts_fail_closed": 4,
        "hosts_total": 4,
        "fuzz_ok": True,
        "property_tests_ok": True,
    }
    assert set(details["large_input"]) == {"oversized", "deep", "over_cap", "budget"}
    assert details["property_tests"]["hypothesis"]["seed"] == SEED
    assert all(t["valid_examples"] >= MIN for t in details["property_tests"]["hypothesis"]["tests"])
    path = tmp_path / "robustness.json"
    ev.write_json(path, ev.envelope(metrics, details, measured_on=ev.today(), sha="x"))
    report = rs.compute(THRESHOLDS, rs.load_toml(ROOT / "gates" / "baseline.toml"), tmp_path, ev.today())
    assert next(d for d in report.dimensions if d.name == "robustness").score == 10.0


def _mutate(rows, predicate, **change):
    hit = 0
    out = []
    for r in rows:
        if predicate(r):
            hit += 1
            r = {**r, **{k: v for k, v in change.items() if k != "hypothesis"}}
            if "hypothesis" in change:
                r["hypothesis"] = (
                    None if change["hypothesis"] is None else {**r["hypothesis"], **change["hypothesis"]}
                )
        out.append(r)
    assert hit, "the mutation must hit a row"
    return out


FC = "tests/hooks/test_hooks_fail_closed.py"
PROPS = "tests/test_engine_properties.py"
FUZZ = "tests/test_fuzz_parsers.py"


@pytest.mark.parametrize(
    ("predicate", "change", "expected"),
    [
        (
            lambda r: r["file"] == FC and r["function"] == "test_whole_file_case" and r["host"] == "codex",
            {"outcome": "failed"},
            {"hosts_fail_closed": 3},
        ),
        (lambda r: r["file"] == FC and r["host"] is None, {"outcome": "error"}, {"hosts_fail_closed": 0}),
        (
            lambda r: r["function"] == "test_unreadable_stdin_fails_closed" and r["host"] == "cursor",
            {"outcome": "skipped"},
            {"hosts_fail_closed": 3},
        ),
        (lambda r: r["function"] == "test_a_budget_case", {"outcome": "failed"}, {"large_input_ok": False}),
        (
            lambda r: r["file"] == "tests/test_finding_cap.py",
            {"outcome": "skipped"},
            {"large_input_ok": False},
        ),
        (
            lambda r: (
                r["file"] == "tests/hooks/test_hooks_over_cap.py"
                or r["file"] == "tests/test_finding_cap.py"
                or r["function"]
                in ("test_past_the_cap_case", "test_capped_findings_fit_the_schema_with_a_marker")
            ),
            {"outcome": "skipped"},
            {"large_input_ok": False},
        ),
        (lambda r: r["file"] == FUZZ and r["host"] == "copilot", {"outcome": "failed"}, {"fuzz_ok": False}),
        (
            lambda r: r["file"] == FUZZ and r["host"] == "copilot",
            {"hypothesis": {"valid_examples": MIN - 1}},
            {"fuzz_ok": False},
        ),
        (
            lambda r: (
                r["file"] == "tests/hooks/test_hooks_hostile_content.py"
                and r["function"] == "test_whole_file_case"
                and r["host"] == "codex"
            ),
            {"outcome": "failed"},
            {"fuzz_ok": False},
        ),
        (
            lambda r: r["file"] == PROPS and "hypothesis" in r,
            {"hypothesis": {"valid_examples": MIN - 1}},
            {"property_tests_ok": False},
        ),
        (
            lambda r: r["file"] == PROPS and "hypothesis" in r,
            {"hypothesis": {"seed": SEED + 1}},
            {"property_tests_ok": False},
        ),
        (
            lambda r: r["file"] == PROPS and "hypothesis" in r,
            {"hypothesis": {"database": True}},
            {"property_tests_ok": False},
        ),
        (
            lambda r: r["file"] == PROPS and "hypothesis" in r,
            {"hypothesis": {"max_examples": MIN - 1}},
            {"property_tests_ok": False},
        ),
        (
            lambda r: r["file"] == PROPS and "hypothesis" in r,
            {"hypothesis": {"valid_examples": None}},
            {"property_tests_ok": False},
        ),
        (
            lambda r: r["file"] == PROPS and "hypothesis" in r,
            {"hypothesis": None},
            {"property_tests_ok": False},
        ),
        (
            lambda r: r["function"] == "test_not_a_property",
            {"outcome": "failed"},
            {"property_tests_ok": False},
        ),
    ],
    ids=[
        "one-host-fails",
        "host-independent-error",
        "required-only-skipped",
        "budget-fails",
        "one-suite-only-skipped",
        "whole-category-skipped",
        "fuzz-target-fails",
        "fuzz-too-few-examples",
        "hostile-content-fails",
        "too-few-examples",
        "other-seed",
        "example-database",
        "max-examples-low",
        "valid-examples-unknown",
        "no-hypothesis-tests",
        "non-property-test-in-suite-fails",
    ],
)
def test_a_failing_suite_lowers_its_own_metric(predicate, change, expected):
    metrics, _ = rb.build(results(_mutate(good_rows(), predicate, **change)), THRESHOLDS)
    good = {
        "large_input_ok": True,
        "hosts_fail_closed": 4,
        "hosts_total": 4,
        "fuzz_ok": True,
        "property_tests_ok": True,
    }
    assert metrics == {**good, **expected}


def test_a_host_missing_a_required_test_is_not_counted():
    rows = [
        r
        for r in good_rows()
        if not (r["host"] == "copilot" and r["function"] == "test_bad_arguments_fail_closed_before_reading")
    ]
    metrics, details = rb.build(results(rows), THRESHOLDS)
    assert metrics["hosts_fail_closed"] == 3
    assert details["fail_closed"]["hosts"]["copilot"]["required_without_a_pass"] == [
        f"{FC}::test_bad_arguments_fail_closed_before_reading"
    ]


def test_claude_codes_deep_event_test_counts_for_claude_code_only():
    rows = [
        r
        for r in good_rows()
        if r["function"] != "test_every_host_fails_closed_on_a_deeper_event" or r["host"] != "claude-code"
    ]
    rows = [r for r in rows if r["function"] != "test_a_deeper_tool_call_is_denied_as_event_too_deep"]
    rows.append(row("tests/hooks/test_hooks_depth.py", "test_a_deeper_tool_call_is_denied_as_event_too_deep"))
    metrics, details = rb.build(results(rows), THRESHOLDS)
    assert metrics["hosts_fail_closed"] == 4
    failed = _mutate(
        rows,
        lambda r: r["function"] == "test_a_deeper_tool_call_is_denied_as_event_too_deep",
        outcome="failed",
    )
    metrics, details = rb.build(results(failed), THRESHOLDS)
    assert (
        metrics["hosts_fail_closed"] == 3
        and not details["fail_closed"]["hosts"]["claude-code"]["fail_closed"]
    )


def test_a_rule_that_matches_nothing_is_a_definition_error():
    rows = [r for r in good_rows() if r["file"] != "tests/test_finding_cap.py"]
    with pytest.raises(ev.EvidenceDefinitionError, match="test_finding_cap.py"):
        rb.build(results(rows), THRESHOLDS)


def test_the_selection_runs_every_rule_and_whole_files_once():
    args = rb.selection(rb.all_rules())
    assert len(args) == len(set(args))
    for rule in rb.all_rules():
        whole = rule.file in args
        named = rule.functions and all(f"{rule.file}::{n}" in args for n in rule.functions.split("|"))
        assert whole or named, rule
        if whole:
            assert not any(a.startswith(rule.file + "::") for a in args), rule
    for file in {rule.file for rule in rb.all_rules()}:
        assert (ROOT / "sdk" / file).is_file(), file


def test_every_named_test_function_exists_in_the_sdk():
    for rule in rb.all_rules():
        if rule.functions and rb.re.fullmatch(r"\w+(\|\w+)*", rule.functions):
            text = (ROOT / "sdk" / rule.file).read_text(encoding="utf-8")
            for name in rule.functions.split("|"):
                assert f"def {name}(" in text, (rule.file, name)


# --- robustness: main, with a fake run ----------------------------------------------------------


def fake_robustness(
    rows: list[dict[str, Any]] | None,
    *,
    status: int = 0,
    xml: str | None = "match",
    record: dict | None = None,
    python: str = "3.12.13",
):
    def runner(step: ev.Step) -> int:
        work = Path(step.env[ev.RECORD_ENV]).parent
        assert step.env["GT_FUZZ_EXAMPLES"] == str(MIN) and "GT_FUZZ_SEED" in step.unset
        assert str(ev.PLUGIN_DIR) in step.env["PYTHONPATH"].split(os.pathsep)
        if rows is not None:
            data = record or {
                "version": 1,
                "python": python,
                "exitstatus": status,
                "collected": len(rows),
                "tests": rows,
            }
            (work / "robustness-record.json").write_text(json.dumps(data))
        if xml == "match" and rows is not None:
            (work / "robustness.xml").write_text(
                junit([(r["function"], {"xfailed": "skipped"}.get(r["outcome"], r["outcome"])) for r in rows])
            )
        elif xml:
            (work / "robustness.xml").write_text(xml)
        return status

    return runner


def run_rb(tmp_path, runner) -> tuple[int, Path]:
    out = tmp_path / "evidence" / "robustness.json"
    code = rb.main(["--out", str(out), "--work", str(tmp_path / "work"), "--uv", "uv"], runner=runner)
    return code, out


def test_a_complete_run_writes_robustness_evidence(tmp_path):
    code, out = run_rb(tmp_path, fake_robustness(good_rows()))
    assert code == 0
    data = json.loads(out.read_text())
    assert data["metrics"]["hosts_fail_closed"] == 4 and data["commit"] == "0123abc"
    assert data["details"]["tests_python"] == "3.12.13"
    assert data["details"]["command"].startswith("uv run --frozen pytest")
    assert "--junitxml=<junit>" in data["details"]["command"]


def test_a_complete_run_with_a_failure_writes_evidence_and_exits_1(tmp_path):
    rows = _mutate(good_rows(), lambda r: r["function"] == "test_a_budget_case", outcome="failed")
    code, out = run_rb(tmp_path, fake_robustness(rows, status=1))
    assert code == 1 and json.loads(out.read_text())["metrics"]["large_input_ok"] is False


@pytest.mark.parametrize(
    "make",
    [
        lambda rows: fake_robustness(None),  # no record: the session never finished
        lambda rows: fake_robustness(rows, status=2),  # interrupted
        lambda rows: fake_robustness(rows, status=3),  # internal error
        lambda rows: fake_robustness(rows, xml=None),  # no JUnit XML
        lambda rows: fake_robustness(rows, xml=junit([("a", "passed")])),  # XML and record disagree
        lambda rows: fake_robustness(
            rows, record={"version": 1, "exitstatus": 0, "collected": len(rows) + 1, "tests": rows}
        ),
        lambda rows: fake_robustness(
            rows, record={"version": 1, "exitstatus": 1, "collected": len(rows), "tests": rows}
        ),
        lambda rows: fake_robustness(
            rows, record={"version": 2, "exitstatus": 0, "collected": len(rows), "tests": rows}
        ),
        lambda rows: fake_robustness(
            _mutate(rows, lambda r: r["function"] == "test_a_budget_case", function=f"test_x[{PLANTED}]")
        ),
        lambda rows: fake_robustness(
            _mutate(rows, lambda r: r["function"] == "test_a_budget_case", file=f"/etc/{PLANTED}.py")
        ),
        lambda rows: fake_robustness(
            _mutate(rows, lambda r: r["function"] == "test_a_budget_case", outcome="unknown")
        ),
    ],
    ids=[
        "no-record",
        "interrupted",
        "internal-error",
        "no-junit",
        "junit-disagrees",
        "outcome-missing",
        "exit-status-differs",
        "unknown-version",
        "unsafe-function-name",
        "unsafe-file-name",
        "unknown-outcome",
    ],
)
def test_a_partial_robustness_result_writes_nothing(tmp_path, capsys, make):
    out = tmp_path / "evidence" / "robustness.json"
    out.parent.mkdir()
    out.write_text("{}")
    code, _ = run_rb(tmp_path, make(good_rows()))
    assert code == 2 and not out.exists()
    assert PLANTED not in capsys.readouterr().err


def test_an_interpreter_version_that_is_not_one_is_dropped(tmp_path):
    code, out = run_rb(tmp_path, fake_robustness(good_rows(), python=f"3.12 {PLANTED}"))
    assert code == 0 and json.loads(out.read_text())["details"]["tests_python"] == ""


def test_an_out_of_date_definition_writes_nothing_and_exits_3(tmp_path):
    rows = [r for r in good_rows() if r["file"] != "tests/test_json_tools.py"]
    code, out = run_rb(tmp_path, fake_robustness(rows))
    assert code == 3 and not out.exists()


def test_a_host_parameter_that_is_not_a_host_name_is_dropped(tmp_path):
    rows = good_rows() + [row(FC, "test_odd_param", host=PLANTED)]
    code, out = run_rb(tmp_path, fake_robustness(rows))
    text = out.read_text()
    assert code == 0 and PLANTED not in text


# --- the plugin, for real ------------------------------------------------------------------------


SAMPLE = """
import pytest

SECRET = "{planted}"


@pytest.mark.parametrize("host", ["claude-code", "codex"])
@pytest.mark.parametrize("value", [SECRET])
def test_param(host, value):
    print(value)
    assert host


@pytest.mark.parametrize("host", [SECRET, 7])
def test_odd_host(host):
    pass


def test_fails():
    print(SECRET)
    assert SECRET == "nothing", SECRET


def test_skip():
    pytest.skip(SECRET)


@pytest.mark.xfail(reason="planted")
def test_xfail():
    assert SECRET == "nothing"


class TestGroup:
    def test_method(self):
        pass


@pytest.fixture
def broken():
    raise RuntimeError(SECRET)


def test_error(broken):
    pass
"""


def run_plugin(tmp_path: Path, *extra: str) -> tuple[subprocess.CompletedProcess, Path, Path]:
    project = tmp_path / "project"
    (project / "tests").mkdir(parents=True)
    (project / "pytest.ini").write_text("[pytest]\n")
    (project / "tests" / "test_sample.py").write_text(SAMPLE.format(planted=PLANTED))
    record, xml = tmp_path / "record.json", tmp_path / "junit.xml"
    env = {
        **os.environ,
        "PYTHONPATH": str(ev.PLUGIN_DIR),
        ev.RECORD_ENV: str(record),
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": str(tmp_path / "home"),
    }
    for name in ("XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        env[name] = str(tmp_path / "home" / name.lower())
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            ev.PLUGIN,
            f"--junitxml={xml}",
            "tests/test_sample.py",
            *extra,
        ],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    return proc, record, xml


def test_the_plugin_records_outcomes_and_hosts_but_never_values(tmp_path):
    proc, record, xml = run_plugin(tmp_path)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    text = record.read_text()
    assert PLANTED not in text
    found, data = ev.read_record(record)
    outcomes = {(r.function, r.host, r.outcome) for r in found}
    assert outcomes == {
        ("test_param", "claude-code", "passed"),
        ("test_param", "codex", "passed"),
        ("test_odd_host", None, "passed"),
        ("test_fails", None, "failed"),
        ("test_skip", None, "skipped"),
        ("test_xfail", None, "xfailed"),
        ("TestGroup.test_method", None, "passed"),
        ("test_error", None, "error"),
    }
    assert len(found) == data["collected"] == 9 and all(r.file == "tests/test_sample.py" for r in found)
    # The same run's JUnit XML agrees, and evidence built from it holds no planted text.
    counts = ev.parse_junit(xml)
    assert counts.as_dict() == {"cases": 9, "passed": 5, "failed_or_errored": 2, "skipped_or_xfailed": 2}
    work = tmp_path / "work"
    work.mkdir()
    (work / "robustness-record.json").write_text(text)
    (work / "robustness.xml").write_text(xml.read_text())
    collected, python = rb.collect(rb.plan(ROOT, "uv", work, THRESHOLDS), 1, work)
    assert len(collected) == 9 and python == platform.python_version()
    step = ev.Step("pytest-sdk", ["uv", f"--junitxml={xml}"], tmp_path)
    metrics, details = cq.build([(step, 1, xml)], [], [])
    evidence = json.dumps(ev.envelope(metrics, details, measured_on=dt.date(2026, 12, 3), sha="x"))
    assert PLANTED not in evidence and metrics["tests_failed"] == 2


def test_a_session_stopped_early_leaves_an_incomplete_record(tmp_path):
    proc, record, _ = run_plugin(tmp_path, "-x")
    assert proc.returncode == 1
    with pytest.raises(ev.IncompleteResult, match="collected"):
        ev.read_record(record)


def test_the_plugin_refuses_to_run_without_a_record_path(tmp_path, monkeypatch):
    monkeypatch.delenv(ev.RECORD_ENV, raising=False)
    with pytest.raises(pytest.UsageError):
        plugin.pytest_configure(SimpleNamespace(pluginmanager=None))


def test_hypothesis_statistics_are_counted_from_valid_examples():
    stats = {
        "generate-phase": {
            "test-cases": [{"status": "valid"}] * 5 + [{"status": "overrun"}, {"status": "invalid"}]
        },
        "stopped-because": "settings.max_examples=5",
    }
    summary = plugin._summarise(stats)
    assert summary == {
        "valid_examples": 5,
        "generated": 7,
        "statuses": {"valid": 5, "overrun": 1, "invalid": 1},
        "stopped_because": "settings.max_examples=5",
    }
    assert plugin._summarise({})["valid_examples"] == 0


def test_a_hypothesis_test_is_described_by_its_seed_and_settings():
    def wrapped():
        pass

    wrapped.is_hypothesis_test = True
    wrapped._hypothesis_internal_use_seed = SEED
    wrapped._hypothesis_internal_use_settings = SimpleNamespace(
        max_examples=MIN, derandomize=False, database=None
    )
    item = SimpleNamespace(
        nodeid=f"tests/test_p.py::test_p[codex-{PLANTED}]",
        originalname="test_p",
        name=f"test_p[codex-{PLANTED}]",
        cls=None,
        callspec=SimpleNamespace(params={"host": "codex", "value": PLANTED}),
        obj=wrapped,
    )
    described = plugin._describe(item)
    assert described == {
        "file": "tests/test_p.py",
        "function": "test_p",
        "host": "codex",
        "hypothesis": {"seed": SEED, "max_examples": MIN, "derandomize": False, "database": False},
    }
    assert PLANTED not in json.dumps(described)


# --- the workflows --------------------------------------------------


def _workflow(name: str) -> dict[str, Any]:
    import yaml

    data = yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text())
    data["on"] = data.pop(True, data.get("on"))
    return data


EVIDENCE_JOBS = {
    "evidence-detection": ("detection", "uv run --frozen python evaluation/readiness_v2/run.py"),
    "evidence-code-quality": ("code_quality", "python scripts/evidence/code_quality.py"),
    "evidence-robustness": ("robustness", "python scripts/evidence/robustness.py"),
}


def test_each_evidence_job_uploads_only_after_a_clean_run():
    jobs = _workflow("sdk.yml")["jobs"]
    for job_name, (dimension, command) in EVIDENCE_JOBS.items():
        job = jobs[job_name]
        assert job["needs"] == "plan" and job["if"] == "needs.plan.outputs.skip != 'true'"
        assert job["runs-on"] == "ubuntu-latest" and "continue-on-error" not in job
        steps = job["steps"]
        assert steps[0]["with"]["ref"] == "${{ needs.plan.outputs.ref }}"
        assert any(s.get("with", {}).get("python-version") == "3.12" for s in steps)
        run = next(s for s in steps if command in str(s.get("run", "")))
        out = f'--out "$RUNNER_TEMP/evidence/{dimension}.json"'
        assert out in run["run"], job_name
        upload = steps[-1]
        assert upload["uses"].startswith("actions/upload-artifact@")
        assert upload["with"] == {
            "name": f"evidence-{dimension.replace('_', '-')}",
            "path": f"${{{{ runner.temp }}}}/evidence/{dimension}.json",
            "if-no-files-found": "error",
            "retention-days": 30,
        }
        for step in steps:
            # No step may run after a failure: evidence exists only for a clean run.
            assert "if" not in step and "continue-on-error" not in step, (job_name, step)
            assert "|| true" not in str(step.get("run", ""))


def test_the_detection_job_caches_the_corpus_by_its_manifest():
    steps = _workflow("sdk.yml")["jobs"]["evidence-detection"]["steps"]
    cache = next(s for s in steps if s.get("uses", "").startswith("actions/cache@"))
    assert (
        cache["with"]["key"]
        == "readiness-v2-${{ hashFiles('sdk/evaluation/readiness_v2/real_files_v2.json') }}"
    )
    run = next(s for s in steps if "readiness_v2/run.py" in str(s.get("run", "")))
    assert run["env"]["GT_READINESS_CACHE"] == cache["with"]["path"]
    assert "--no-real-files" not in run["run"]
    assert steps.index(cache) < steps.index(run)


def test_the_gate_scores_only_this_runs_evidence():
    workflow = _workflow("sdk.yml")
    gate = workflow["jobs"]["readiness-gate"]
    assert set(gate["needs"]) == {"plan", *EVIDENCE_JOBS}
    assert gate["if"] == "${{ !cancelled() && needs.plan.outputs.skip != 'true' }}"
    download = next(s for s in gate["steps"] if s.get("uses", "").startswith("actions/download-artifact@"))
    assert download["with"] == {
        "pattern": "evidence-*",
        "merge-multiple": True,
        "path": "${{ runner.temp }}/run-evidence",
    }
    score = gate["steps"][-1]["run"]
    assert score.count("--wave 1") == 1 and '--evidence-dir "$RUNNER_TEMP/run-evidence"' in score
    assert 'exit "$status"' in score and "|| true" not in score
    assert "gates/evidence" not in score, "the committed evidence must not be scored as this run's"
    assert workflow["permissions"] == {"contents": "read"}
    assert all("permissions" not in job for job in (gate, *[workflow["jobs"][j] for j in EVIDENCE_JOBS]))
