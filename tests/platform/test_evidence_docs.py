"""scripts/evidence/docs.py: a quickstart counts as tested only when its E2E test ran and
passed on this build, and the security-model page only when its drift test passed here.

The E2E run is a fake report directory (test_evidence_enforcement.FakeRun) and the drift
test's pytest run a fake runner leaving a record and JUnit XML; each guard fails on a
planted violation. Nothing is written outside ``tmp_path``.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from test_evidence_enforcement import NOW, PLANTED, SHA, FakeRun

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


docs = _load("gt_evidence_docs", EVIDENCE / "docs.py")
rs = sys.modules.get("readiness_score_for_enforcement") or _load(
    "readiness_score_for_docs", ROOT / "scripts" / "readiness_score.py"
)
TESTED = [h for h in docs.QUICKSTARTS if h not in docs.UNTESTABLE]


@pytest.fixture(autouse=True)
def evidence_dir(monkeypatch, tmp_path) -> Path:
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    directory = tmp_path / "gates" / "evidence"
    directory.mkdir(parents=True)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", directory)
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    return directory


def drift_run(outcomes: dict[str, str] | None = None, *, status: int | None = None, files: str | None = None):
    """A runner that leaves the drift test's record and JUnit XML."""
    outcomes = outcomes if outcomes is not None else {"test_a": "passed", "test_b": "passed"}

    def runner(step: ev.Step) -> int:
        rows = [
            {"file": files or docs.DRIFT_TEST, "function": name, "outcome": outcome, "host": None}
            for name, outcome in outcomes.items()
        ]
        failing = sum(1 for r in rows if r["outcome"] in ("failed", "error"))
        code = status if status is not None else (1 if failing else 0)
        record = {
            "version": 2,
            "python": "3.12.13",
            "exitstatus": code,
            "collected": len(rows),
            "deselected": 0,
            "collect_skipped": 0,
            "tests": rows,
        }
        Path(step.env[ev.RECORD_ENV]).write_text(json.dumps(record))
        cases, counts = [], {"failure": 0, "skipped": 0}
        for row in rows:
            inner = ""
            if row["outcome"] == "failed":
                counts["failure"] += 1
                inner = f"<failure message='{PLANTED}'/>"
            elif row["outcome"] == "skipped":
                counts["skipped"] += 1
                inner = "<skipped type='pytest.skip' message='no'/>"
            cases.append(
                f"<testcase classname='tests.platform.x' name='{row['function']}'>{inner}</testcase>"
            )
        head = f"tests='{len(rows)}' failures='{counts['failure']}' errors='0' skipped='{counts['skipped']}'"
        junit = next(a for a in step.argv if a.startswith("--junitxml=")).split("=", 1)[1]
        Path(junit).write_text(
            f"<testsuites><testsuite name='pytest' {head}>{''.join(cases)}</testsuite></testsuites>"
        )
        return code

    return runner


def produce(tmp_path: Path, run: FakeRun, runner=None, **write: Any) -> tuple[int, dict[str, Any] | None]:
    report = run.write(tmp_path / "e2e-report", **write)
    out = ev.EVIDENCE_DIR / "docs.json"
    code = docs.main(
        ["--e2e-report", str(report), "--out", str(out), "--work", str(tmp_path / "work")],
        runner=runner or drift_run(),
        now=NOW,
    )
    return code, (json.loads(out.read_text()) if out.exists() else None)


def with_quickstarts(status: dict[str, str] | None = None, trust: str | None = "pass") -> FakeRun:
    run = FakeRun()
    for host in TESTED:
        run.quickstart(host, (status or {}).get(host, "pass"))
    if trust is not None:
        run.quickstart_trust("codex", trust)
    return run


def test_every_tested_quickstart_and_the_page_score(tmp_path):
    code, evidence = produce(tmp_path, with_quickstarts())
    assert code == 0 and evidence["commit"] == SHA
    assert evidence["metrics"] == {
        "quickstarts_tested": len(TESTED),
        "hosts_supported": len(docs.QUICKSTARTS),
        "security_model_page": True,
    }
    assert evidence["details"]["quickstarts"]["vscode"]["tested"] is False
    assert evidence["details"]["product_failures"] == []
    assert "on the real host" in evidence["details"]["quickstarts"]["codex"]["why"]
    score = rs.score_docs(evidence["metrics"], {})
    assert score == pytest.approx(round(10 * (0.7 * len(TESTED) / len(docs.QUICKSTARTS) + 0.3), 2))
    assert PLANTED not in json.dumps(evidence)


def test_the_hosts_supported_are_the_five_hosts_and_each_has_a_page():
    assert set(docs.QUICKSTARTS) == {"claude-code", "codex", "copilot", "cursor", "vscode"}
    for page in docs.QUICKSTARTS.values():
        assert (ROOT / page).is_file(), page


def test_codex_counts_only_with_its_trust_step_on_the_real_host(tmp_path):
    # Review 1, N5: a user who skips /hooks gets no protection; only a real Codex shows it.
    code, evidence = produce(tmp_path, with_quickstarts(trust=None))
    assert code == 0 and evidence["metrics"]["quickstarts_tested"] == len(TESTED) - 1
    assert "needs a real-host run" in evidence["details"]["quickstarts"]["codex"]["why"]
    run = with_quickstarts(trust=None)
    run.quickstart_trust("codex", outcome="skipped")  # the fast tier without real hosts
    code, evidence = produce(tmp_path / "skipped", run)
    assert code == 0 and evidence["details"]["quickstarts"]["codex"]["tested"] is False
    code, evidence = produce(tmp_path / "failed", with_quickstarts(trust="fail"))
    assert code == 1 and evidence["metrics"]["quickstarts_tested"] == len(TESTED) - 1
    assert evidence["details"]["product_failures"] == ["codex: its trust step failed on the real host"]


def test_a_failed_quickstart_is_not_counted(tmp_path):
    code, evidence = produce(tmp_path, with_quickstarts({"cursor": "fail"}))
    assert code == 1
    assert evidence["metrics"]["quickstarts_tested"] == len(TESTED) - 1
    assert evidence["details"]["quickstarts"]["cursor"]["tested"] is False
    assert evidence["details"]["product_failures"] == ["cursor: its quickstart test failed"]


def test_a_failed_drift_test_leaves_the_page_unproven(tmp_path):
    code, evidence = produce(
        tmp_path, with_quickstarts(), drift_run({"test_a": "passed", "test_b": "failed"})
    )
    assert code == 1 and evidence["metrics"]["security_model_page"] is False
    assert evidence["details"]["product_failures"] == [
        "docs/security-model.md: missing, or its drift test failed"
    ]


def _breach(tmp_path, run: FakeRun, runner=None, **write: Any) -> None:
    stale = ev.EVIDENCE_DIR / "docs.json"
    stale.write_text("{}")
    code, evidence = produce(tmp_path, run, runner, **write)
    assert code in (2, 3), code
    assert evidence is None and not stale.exists()


def test_a_skipped_quickstart_case_writes_nothing(tmp_path):
    run = FakeRun()
    for host in TESTED:
        run.quickstart(host, "pass", outcome="skipped" if host == "codex" else None)
    _breach(tmp_path, run)


def test_a_quickstart_passing_with_a_failed_result_writes_nothing(tmp_path):
    run = FakeRun()
    for host in TESTED:
        run.quickstart(host, "fail" if host == "codex" else "pass", outcome="passed")
    _breach(tmp_path, run)


def test_no_quickstart_category_writes_nothing(tmp_path):
    _breach(tmp_path, FakeRun())


def test_the_suite_testing_other_hosts_is_a_definition_error(tmp_path):
    run = with_quickstarts()
    run.quickstart("vscode")
    _breach(tmp_path, run)
    run = FakeRun()
    for host in TESTED[:-1]:
        run.quickstart(host)
    _breach(tmp_path, run)


def test_a_run_of_another_build_writes_nothing(tmp_path):
    run = with_quickstarts()
    run.meta["identity"] = "git:" + "0" * 40
    _breach(tmp_path, run)


@pytest.mark.parametrize(
    "runner",
    [
        drift_run(status=2),
        drift_run({"test_a": "passed", "test_b": "skipped"}),
        drift_run(files="tests/platform/test_other.py"),
    ],
    ids=["interrupted", "skipped", "other-file"],
)
def test_an_incomplete_drift_run_writes_nothing(tmp_path, runner):
    _breach(tmp_path, with_quickstarts(), runner)


def test_the_drift_test_runs_with_missing_modules_failing():
    step = docs.plan(ROOT, "uv", Path("/nonexistent-work"))
    assert step.env["GT_REQUIRE_SPEC"] == "1" and step.argv[-1] == docs.DRIFT_TEST
    assert set(ev.UNSET_FOR_PYTEST) <= set(step.unset)
