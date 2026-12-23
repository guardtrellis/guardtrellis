"""scripts/evidence/: the Wave 1 gate's evidence comes only from complete, real runs that
kept the measurement's protocol.

The scripts are fed fake runs (a runner that leaves JUnit XML and a per-test record in
``tmp_path``), and the pytest plugin runs for real on small suites written to
``tmp_path``. Each guard is proved on a planted violation:

- a protocol breach (a partial result, a crash, a deselected or skipped test, another
  seed, too few examples, a missing fuzz target, a short suite, a dirty checkout) writes
  no evidence and leaves none from before;
- a product failure (a failing test, a host that fails open) writes evidence that says so;
- a credential planted in test names, parameters, output and failure messages never
  reaches the evidence.

Nothing is written outside ``tmp_path``: gates/evidence/ is moved there for each test.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import platform
import random
import signal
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
SHA = "ab" * 20
REAL_CHECKOUT = ev.checkout
# A credential-shaped value made at run time; no file holds one.
PLANTED = "ghp_" + "".join(
    random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(36)
)


@pytest.fixture(autouse=True)
def evidence_dir(monkeypatch, tmp_path) -> Path:
    """HOME and XDG under tmp_path; gates/evidence/ is tmp_path/gates/evidence; the
    checkout is clean at SHA unless a test says otherwise."""
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    directory = tmp_path / "gates" / "evidence"
    directory.mkdir(parents=True)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", directory)
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    return directory


def baseline() -> dict[str, Any]:
    return rs.load_toml(ROOT / "gates" / "baseline.toml")


# --- JUnit XML ---------------------------------------------------------------------------


def junit(cases: list[tuple[str, str]], *, declared: dict[str, int] | None = None) -> str:
    """JUnit XML as pytest writes it; each case is (name, outcome). Failure messages and
    names carry the planted value, which must never be read into evidence."""
    body = []
    counts = {"failure": 0, "error": 0, "skipped": 0}
    kinds = {"failed": "failure", "error": "error", "skipped": "skipped", "xfailed": "skipped"}
    for name, outcome in cases:
        child = kinds.get(outcome)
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


def test_a_class_based_case_maps_to_its_file_and_class(tmp_path):
    # Wave 2 review 1, N7: "tests.test_x.TestC" is tests/test_x.py, class TestC.
    xml = (
        '<testsuites><testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0">'
        '<testcase classname="tests.test_x.TestC" name="test_y[a]"/>'
        '<testcase classname="tests.sub.test_z" name="test_w"/>'
        "</testsuite></testsuites>"
    )
    path = tmp_path / "r.xml"
    path.write_text(xml)
    cases = ev.junit_cases(path)
    assert [c.test for c in cases] == ["tests/test_x.py::TestC::test_y[a]", "tests/sub/test_z.py::test_w"]
    with pytest.raises(ev.IncompleteResult):
        ev.split_classname("TestOnly")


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


# --- the output file, the checkout, the environment ------------------------------------------


def test_evidence_is_never_written_through_a_link(tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text("keep")
    link = tmp_path / "out.json"
    link.symlink_to(target)
    with pytest.raises(OSError, match="symbolic link"):
        ev.write_json(link, {"a": 1})
    assert target.read_text() == "keep"


def test_claiming_the_output_removes_only_an_earlier_file_in_gates_evidence(tmp_path, evidence_dir):
    earlier = evidence_dir / "robustness.json"
    earlier.write_text("{}")
    ev.claim_output(earlier)
    assert not earlier.exists()
    ev.claim_output(evidence_dir / "never-written.json")  # nothing there: fine
    elsewhere = tmp_path / "thresholds.toml"  # a typo for --out must not delete anything
    elsewhere.write_text("keep")
    with pytest.raises(ev.ProtocolViolation, match="outside gates/evidence"):
        ev.claim_output(elsewhere)
    assert elsewhere.read_text() == "keep"
    target = tmp_path / "target.json"
    target.write_text("keep")
    (evidence_dir / "linked.json").symlink_to(target)
    with pytest.raises(ev.ProtocolViolation, match="symbolic link"):
        ev.claim_output(evidence_dir / "linked.json")
    assert target.read_text() == "keep" and (evidence_dir / "linked.json").is_symlink()
    (evidence_dir / "a-directory.json").mkdir()
    with pytest.raises(ev.ProtocolViolation):
        ev.claim_output(evidence_dir / "a-directory.json")


def test_a_linked_evidence_directory_is_not_gates_evidence(tmp_path, monkeypatch):
    real = tmp_path / "real-evidence"
    real.mkdir()
    (real / "x.json").write_text("keep")
    link = tmp_path / "linked-evidence"
    link.symlink_to(real)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", link)
    with pytest.raises(ev.ProtocolViolation):
        ev.claim_output(link / "x.json")
    assert (real / "x.json").read_text() == "keep"


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args], cwd=repo, capture_output=True, text=True, check=True
    )
    return out.stdout.strip()


def test_commit_is_the_checked_out_head_and_a_dirty_tree_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    monkeypatch.setenv("GITHUB_SHA", "0" * 40)  # never the commit measured
    for key in ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"):
        monkeypatch.setenv(key, "t")
    for key in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"):
        monkeypatch.setenv(key, "t@example.invalid")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text("gates/evidence/*.json\n")
    (repo / "code.py").write_text("x = 1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "c")
    head = _git(repo, "rev-parse", "HEAD")
    assert REAL_CHECKOUT(repo) == head
    (repo / "gates" / "evidence").mkdir(parents=True)
    (repo / "gates" / "evidence" / "robustness.json").write_text("{}")  # ignored: still clean
    assert REAL_CHECKOUT(repo) == head
    (repo / "code.py").write_text("x = 2\n")
    with pytest.raises(ev.ProtocolViolation, match="1 uncommitted or untracked"):
        REAL_CHECKOUT(repo)
    _git(repo, "checkout", "-q", "--", "code.py")
    (repo / "new.py").write_text("")
    with pytest.raises(ev.ProtocolViolation, match="uncommitted or untracked"):
        REAL_CHECKOUT(repo)
    (tmp_path / "plain").mkdir()
    with pytest.raises(ev.ProtocolViolation, match="not a git checkout"):
        REAL_CHECKOUT(tmp_path / "plain")


def test_measured_runs_never_inherit_settings_that_change_what_runs(monkeypatch, capfd, tmp_path):
    names = list(ev.UNSET_FOR_PYTEST)
    for name in names:
        monkeypatch.setenv(name, "--deselect tests/x.py::y" if name == "PYTEST_ADDOPTS" else "1")
    probe = "import json, os, sys; print(json.dumps({k: os.environ.get(k) for k in sys.argv[1:]}))"
    step = ev.Step("probe", [sys.executable, "-c", probe, *names], tmp_path, {"KEPT": "1"})
    assert ev.run_step(step) == 0
    seen = json.loads(capfd.readouterr().out.splitlines()[1])  # after the group line
    assert seen == dict.fromkeys(names)
    assert ev.ignored_settings([step]) == sorted(names)
    # A step's own setting is kept even when its name is one that is never inherited.
    own = ev.Step(
        "own", [sys.executable, "-c", probe, "GT_FUZZ_EXAMPLES"], tmp_path, {"GT_FUZZ_EXAMPLES": "1000"}
    )
    assert ev.run_step(own) == 0
    assert json.loads(capfd.readouterr().out.splitlines()[1]) == {"GT_FUZZ_EXAMPLES": "1000"}
    suites, _, _ = cq.plan(ROOT, "uv", tmp_path)
    for measured in [*(s.step for s in suites), rb.plan(ROOT, "uv", tmp_path, THRESHOLDS)]:
        assert set(ev.UNSET_FOR_PYTEST) <= set(measured.unset), measured.name
        assert measured.env["PYTHONPATH"] == str(ev.PLUGIN_DIR), measured.name  # nothing inherited


def test_an_ignored_interrupt_is_restored_for_the_children():
    before = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        ev.reset_interrupt()
        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
    finally:
        signal.signal(signal.SIGINT, before)


# --- code_quality --------------------------------------------------------------------------------


def record(rows: list[dict[str, Any]], status: int = 0, **extra: Any) -> dict[str, Any]:
    return {
        "version": 2,
        "python": "3.12.13",
        "exitstatus": status,
        "collected": len(rows),
        "deselected": 0,
        "collect_skipped": 0,
        "tests": rows,
        **extra,
    }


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


def write_run(step: ev.Step, rows: list[dict[str, Any]] | None, status: int, **change: Any) -> None:
    """Leave the record and JUnit XML a pytest step would, for ``rows``."""
    if rows is None:
        return
    Path(step.env[ev.RECORD_ENV]).write_text(json.dumps(record(rows, status, **change.get("record", {}))))
    xml = change.get("xml", junit([(r["function"], r["outcome"]) for r in rows]))
    if xml is not None:
        Path(next(a for a in step.argv if a.startswith("--junitxml=")).split("=", 1)[1]).write_text(xml)


SDK_ROWS = [
    row("tests/test_a.py", "test_a"),
    row("tests/test_a.py", "test_b"),
    row("tests/test_b.py", "test_c"),
]
PLATFORM_ROWS = [row("platform/test_p.py", "test_p")]
COUNTS = {
    "sdk": {"count": 3, "skipped": 0, "varies": {"tests/test_v.py::test_varies": "runs only somewhere"}},
    "platform": {"count": 1, "skipped": 0},
    "structure": {"count": 0, "skipped": 0},
}
ALLOWED_AUDIT = (
    "tests/hooks/test_hooks_audit_scan_errors.py::test_audit_never_blocks_an_event_of_the_wrong_shape"
)


def fake_code_quality(
    sdk: list[dict[str, Any]] | None = SDK_ROWS,
    platform_rows: list[dict[str, Any]] | None = PLATFORM_ROWS,
    statuses: dict[str, int] | None = None,
    change: dict[str, dict[str, Any]] | None = None,
    raises: BaseException | None = None,
):
    """A runner: each pytest step leaves its rows' record and JUnit XML and exits 1 when a
    row failed, else 0; mypy and ruff exit 0. ``statuses`` and ``change`` override."""
    statuses, change = statuses or {}, change or {}
    rows = {"pytest-sdk": sdk, "pytest-platform-structure": platform_rows}
    ran: list[str] = []

    def runner(step: ev.Step) -> int:
        ran.append(step.name)
        if raises is not None:
            raise raises
        if step.name in rows:
            these = rows[step.name]
            failing = any(r["outcome"] in ("failed", "error") for r in these or [])
            status = statuses.get(step.name, 1 if failing else 0)
            write_run(step, these, status, **change.get(step.name, {}))
            return status
        return statuses.get(step.name, 0)

    runner.ran = ran  # type: ignore[attr-defined]
    return runner


def run_cq(
    tmp_path, runner, counts: dict[str, Any] | None = None, out: Path | None = None
) -> tuple[int, Path]:
    path = tmp_path / "test_counts.json"
    path.write_text(json.dumps({"suites": counts or COUNTS}))
    argv = ["--work", str(tmp_path / "work"), "--uv", "uv", "--counts", str(path)]
    if out is not None:
        argv += ["--out", str(out)]
    code = cq.main(argv, runner=runner)
    return code, out or ev.EVIDENCE_DIR / "code_quality.json"


def test_a_clean_complete_run_writes_code_quality_evidence(tmp_path):
    runner = fake_code_quality()
    code, out = run_cq(tmp_path, runner)
    assert code == 0
    data = json.loads(out.read_text())
    assert data["metrics"] == {"tests_passed": 4, "tests_failed": 0, "typecheck_ok": True, "lint_ok": True}
    assert data["commit"] == SHA and data["measured_on"] == ev.today().isoformat()
    assert data["details"]["tests_python"] == "3.12.13"  # the suites' interpreter, not ours
    assert "mutation_score" not in data["metrics"]
    assert runner.ran == [
        "pytest-sdk",
        "pytest-platform-structure",
        *[n for n, _, _ in cq.MYPY_RUNS],
        "ruff-check",
        "ruff-format",
    ]
    # The gate reads it: tests, types and lint pass; no mutation score yet, so 8.0.
    report = rs.compute(THRESHOLDS, baseline(), out.parent, ev.today())
    assert next(d for d in report.dimensions if d.name == "code_quality").score == 8.0


FAILING_SDK = [
    row("tests/test_a.py", "test_a"),
    row("tests/test_a.py", "test_b", "failed"),
    row("tests/t.py", "t", "error"),
]


@pytest.mark.parametrize(
    ("args", "metrics"),
    [
        ({"sdk": FAILING_SDK}, {"tests_passed": 2, "tests_failed": 2}),
        ({"statuses": {"mypy-examples": 1}}, {"typecheck_ok": False}),
        ({"statuses": {"ruff-format": 1}}, {"lint_ok": False}),
    ],
    ids=["failing-tests", "type-errors", "unformatted"],
)
def test_product_failures_are_written_as_measured_and_exit_1(tmp_path, args, metrics):
    code, out = run_cq(tmp_path, fake_code_quality(**args))
    assert code == 1
    data = json.loads(out.read_text())["metrics"]
    assert {k: data[k] for k in metrics} == metrics


ONE_FAILURE = [*SDK_ROWS[:2], row("tests/t.py", "t", "failed")]


@pytest.mark.parametrize(
    "args",
    [
        {"sdk": None},  # no record or XML
        {"change": {"pytest-sdk": {"xml": junit([("a", "passed")])}}},
        {"change": {"pytest-sdk": {"xml": junit([(r["function"], "passed") for r in SDK_ROWS])[:-30]}}},
        {"statuses": {"pytest-sdk": 2}},  # interrupted
        {"sdk": ONE_FAILURE, "statuses": {"pytest-sdk": 2}},
        {"statuses": {"pytest-platform-structure": 5}},  # none collected
        {"statuses": {"pytest-sdk": 1}},  # exit 1, nothing failed
        {"sdk": ONE_FAILURE, "statuses": {"pytest-sdk": 0}},
        {"statuses": {"mypy": 2}},  # mypy crashed
        {"statuses": {"ruff-check": 2}},  # ruff crashed
        {"statuses": {"ruff-check": -9}},  # killed
        {"change": {"pytest-sdk": {"record": {"deselected": 2}}}},
        {"change": {"pytest-sdk": {"record": {"collect_skipped": 1}}}},
        {"sdk": SDK_ROWS[:2]},  # short of the baseline
        {"sdk": [*SDK_ROWS[:2], row("tests/test_b.py", "test_c", "skipped")]},
        {"sdk": [*SDK_ROWS[:2], row("tests/test_b.py", "test_c", "xfailed")]},
        {"sdk": [*SDK_ROWS[:2], row("tests/test_b.py", "test_c", "xpassed")]},
        {"sdk": [*SDK_ROWS, *[row(*ALLOWED_AUDIT.split("::"), "skipped")] * 2]},  # one more than allowed
        {"platform_rows": [row("platform/test_p.py", f"test_{PLANTED}[x]")]},  # not an identifier
    ],
    ids=[
        "missing",
        "junit-disagrees",
        "truncated",
        "interrupted",
        "interrupted-after-a-failure",
        "no-tests",
        "status-without-failures",
        "failures-without-status",
        "mypy-crash",
        "ruff-crash",
        "killed",
        "deselected",
        "module-skipped-whole",
        "short-of-baseline",
        "skipped",
        "xfail-marked",
        "xpassed",
        "more-skips-than-allowed",
        "unsafe-name",
    ],
)
def test_a_protocol_breach_writes_nothing_and_leaves_no_earlier_evidence(
    tmp_path, capsys, evidence_dir, args
):
    earlier = evidence_dir / "code_quality.json"
    earlier.write_text('{"measured_on": "2026-12-01", "metrics": {"tests_passed": 1}}')
    code, _ = run_cq(tmp_path, fake_code_quality(**args))
    assert code == 2
    assert not earlier.exists()
    err = capsys.readouterr().err
    assert "no evidence written" in err and PLANTED not in err


def test_listed_skips_are_allowed_and_recorded_by_function(tmp_path):
    sdk = [
        *SDK_ROWS,
        row("tests/test_v.py", "test_varies", "skipped"),
        row(*ALLOWED_AUDIT.split("::"), "skipped"),
    ]
    code, out = run_cq(tmp_path, fake_code_quality(sdk=sdk))
    assert code == 0
    suite = json.loads(out.read_text())["details"]["suites"][0]
    assert suite["skipped_or_xfail_marked"] == {"tests/test_v.py::test_varies": 1, ALLOWED_AUDIT: 1}
    # The suite's `skipped` count allows that many more, anywhere.
    counts = {**COUNTS, "sdk": {**COUNTS["sdk"], "skipped": 1}}
    sdk = [*SDK_ROWS, row("tests/test_b.py", "test_d", "skipped")]
    assert run_cq(tmp_path, fake_code_quality(sdk=sdk), counts=counts)[0] == 0
    # A listed case of a parametrized test allows one skip of its function (PR #148).
    cases = {"tests/test_p.py::test_p[1]": "as root", "tests/test_p.py::test_p[2]": "as root"}
    counts = {**COUNTS, "sdk": {**COUNTS["sdk"], "varies": cases}}
    sdk = [*SDK_ROWS, *[row("tests/test_p.py", "test_p", "skipped")] * 2]
    assert run_cq(tmp_path, fake_code_quality(sdk=sdk), counts=counts)[0] == 0
    assert run_cq(tmp_path, fake_code_quality(sdk=[*sdk, sdk[-1]]), counts=counts)[0] == 2


@pytest.mark.parametrize("error", [OSError("uv not found"), KeyboardInterrupt()], ids=["crash", "interrupt"])
def test_a_crashed_or_interrupted_run_leaves_no_evidence(tmp_path, evidence_dir, error):
    earlier = evidence_dir / "code_quality.json"
    earlier.write_text('{"measured_on": "2026-12-01", "metrics": {}}')
    with pytest.raises(type(error)):
        run_cq(tmp_path, fake_code_quality(raises=error))
    assert list(evidence_dir.iterdir()) == []


def test_an_existing_output_outside_gates_evidence_is_refused_before_running(tmp_path):
    out = tmp_path / "elsewhere" / "code_quality.json"
    out.parent.mkdir()
    out.write_text("keep")
    runner = fake_code_quality()
    code, _ = run_cq(tmp_path, runner, out=out)
    assert code == 2 and runner.ran == [] and out.read_text() == "keep"
    fresh = tmp_path / "elsewhere" / "fresh.json"
    assert run_cq(tmp_path, fake_code_quality(), out=fresh)[0] == 0 and fresh.exists()


def test_a_dirty_checkout_or_a_moving_head_writes_nothing(tmp_path, monkeypatch, evidence_dir):
    def dirty(root=None):
        raise ev.ProtocolViolation("the checkout has 1 uncommitted or untracked paths")

    monkeypatch.setattr(ev, "checkout", dirty)
    runner = fake_code_quality()
    assert run_cq(tmp_path, runner)[0] == 2 and runner.ran == []
    heads = iter([SHA, "cd" * 20])
    monkeypatch.setattr(ev, "checkout", lambda root=None: next(heads))
    assert run_cq(tmp_path, fake_code_quality())[0] == 2
    assert list(evidence_dir.iterdir()) == []


def test_unreadable_baseline_counts_write_nothing_before_running(tmp_path):
    runner = fake_code_quality()
    argv = ["--work", str(tmp_path / "w"), "--counts", str(tmp_path / "absent.json")]
    assert cq.main(argv, runner=runner) == 2
    assert runner.ran == []


def test_each_run_reads_only_its_own_new_reports(tmp_path):
    # An earlier run's reports in --work are never read: each run makes a new directory.
    work = tmp_path / "work"
    work.mkdir()
    (work / "pytest-sdk.xml").write_text(junit([(r["function"], "passed") for r in SDK_ROWS]))
    (work / "pytest-sdk-record.json").write_text(json.dumps(record(SDK_ROWS)))
    assert run_cq(tmp_path, fake_code_quality(sdk=None))[0] == 2


def test_the_baseline_and_allowed_skips_name_real_suites_and_tests():
    counts = json.loads((ROOT / "gates" / "test_counts.json").read_text())["suites"]
    suites, _, _ = cq.plan(ROOT, "uv", Path("/nonexistent-work"))
    assert [s.suites for s in suites] == [("sdk",), ("platform", "structure")]
    assert all(name in counts for s in suites for name in s.suites)
    for suite, nodes in cq.ALLOWED_SKIPS.items():
        assert suite in counts
        base = ROOT / "sdk" if suite == "sdk" else ROOT  # the platform suites run from the root
        for node, (count, reason) in nodes.items():
            file, function = node.split("::")
            assert f"def {function}(" in (base / file).read_text(encoding="utf-8"), node
            assert count > 0 and reason
    # Every Stripe suffix now has a defined result, including the known misses.
    assert set(cq.ALLOWED_SKIPS["sdk"]) == {ALLOWED_AUDIT}
    # The one platform skip allowed here (no PowerShell on the machine) cannot hide in CI:
    # platform.yml runs that suite with GT_REQUIRE_TOOLS=1, which fails it instead.
    assert set(cq.ALLOWED_SKIPS["platform"]) == {
        "tests/platform/test_release_dry_run.py::test_with_real_pwsh_a_script_is_parsed_and_never_run"
    }
    assert _workflow("platform.yml")["jobs"]["scripts"]["env"]["GT_REQUIRE_TOOLS"] == "1"


def test_code_quality_runs_the_ci_commands():
    suites, mypy, ruff = cq.plan(ROOT, "uv", Path("/nonexistent-work"))
    sdk_step = suites[0].step
    assert sdk_step.argv[:6] == ["uv", "run", "--frozen", "--group", "observability", "pytest"]
    assert sdk_step.cwd == ROOT / "sdk" and sdk_step.env["GT_REQUIRE_SPEC"] == "1"
    assert sdk_step.argv[sdk_step.argv.index(ev.PLUGIN) - 1] == "-p"
    assert suites[1].step.argv[-2:] == ["tests/platform", "tests/structure"]
    ci_full = (ROOT / "scripts" / "ci_full.sh").read_text()
    for step in mypy + ruff:
        assert " ".join(step.argv[1:]) in ci_full, step.argv  # exactly what CI runs


# --- robustness: judging a record ---------------------------------------------------------------


REGEX_NAMES = {
    r"test_\w*budget\w*": ["test_a_budget_case"],
    r"test_\w*(past_the_cap|over_cap|capped)\w*": ["test_past_the_cap_case"],
}
HYPOTHESIS_FILES = (rb.FUZZ_FILE, rb.PROPERTY_FILE)


def good_rows() -> list[dict[str, Any]]:
    """A record every rule satisfies: each named function per host, a host-independent
    fail-closed test, exactly the expected Hypothesis tests with their statistics, and a
    plain test beside the properties."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for rule in rb.all_rules():
        if rule.file in HYPOTHESIS_FILES:
            continue
        if rule.functions is None:
            names = ["test_whole_file_case"]
        elif rule.functions in REGEX_NAMES:
            names = REGEX_NAMES[rule.functions]
        else:
            names = rule.functions.split("|")
        for name in names:
            if (rule.file, name) not in seen:
                seen.add((rule.file, name))
                rows.extend(row(rule.file, name, host=host) for host in HOSTS)
    for file, targets in ((rb.FUZZ_FILE, rb.FUZZ_TARGETS), (rb.PROPERTY_FILE, rb.PROPERTIES)):
        for _, name, host in sorted(rb.hypothesis_rows(file, targets), key=str):
            rows.append(row(file, name, host=host, seed=SEED))
    rows.append(
        row("tests/hooks/test_hooks_fail_closed.py", "test_an_unknown_host_blocks_generically_with_exit_2")
    )
    rows.append(row(rb.PROPERTY_FILE, "test_not_a_property"))
    return rows


def as_record(rows: list[dict[str, Any]]) -> ev.Record:
    results = [
        ev.TestResult(r["file"], r["function"], r["outcome"], r["host"], r.get("hypothesis")) for r in rows
    ]
    return ev.Record(results, 1 if any(r.outcome in ev.FAILING for r in results) else 0, "3.12.13")


GOOD = {
    "large_input_ok": True,
    "hosts_fail_closed": 4,
    "hosts_total": 4,
    "fuzz_ok": True,
    "property_tests_ok": True,
}


def test_a_record_that_meets_every_rule_scores_ten(tmp_path):
    metrics, details = rb.build(as_record(good_rows()), THRESHOLDS)
    assert metrics == GOOD
    assert set(details["large_input"]) == {"oversized", "deep", "over_cap", "budget"}
    assert len(details["fuzz"]["hypothesis"]["tests"]) == 14
    assert len(details["property_tests"]["hypothesis"]["tests"]) == 4
    assert all(t["valid_examples"] >= MIN for t in details["property_tests"]["hypothesis"]["tests"])
    ev.write_json(
        tmp_path / "robustness.json", ev.envelope(metrics, details, measured_on=ev.today(), sha=SHA)
    )
    report = rs.compute(THRESHOLDS, baseline(), tmp_path, ev.today())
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
FUZZ = rb.FUZZ_FILE
PROPS = rb.PROPERTY_FILE
DEADLINE = "test_the_internal_deadline_answers_with_the_hosts_block"


def _hyp(file: str):
    return lambda r: r["file"] == file and "hypothesis" in r


@pytest.mark.parametrize(
    ("predicate", "change", "expected"),
    [
        (
            lambda r: r["file"] == FC and r["function"] == "test_whole_file_case" and r["host"] == "codex",
            {"outcome": "failed"},
            {"hosts_fail_closed": 3},
        ),
        (
            lambda r: r["function"] == DEADLINE and r["host"] == "codex",
            {"outcome": "failed"},
            {"hosts_fail_closed": 3},
        ),
        (lambda r: r["file"] == FC and r["host"] is None, {"outcome": "error"}, {"hosts_fail_closed": 0}),
        (lambda r: r["function"] == "test_a_budget_case", {"outcome": "failed"}, {"large_input_ok": False}),
        (lambda r: r["file"] == FUZZ and r["host"] == "copilot", {"outcome": "failed"}, {"fuzz_ok": False}),
        # A fuzz finding stops the search early: fewer examples is then the finding, not a breach.
        (
            lambda r: r["file"] == FUZZ and r["host"] == "copilot",
            {"outcome": "failed", "hypothesis": {"valid_examples": 12}},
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
            _hyp(PROPS),
            {"outcome": "failed", "hypothesis": {"valid_examples": 3}},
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
        "one-host-deadline-fails-open",
        "host-independent-error",
        "budget-fails",
        "fuzz-target-fails",
        "fuzz-finding-stops-early",
        "hostile-content-fails",
        "property-fails",
        "non-property-test-in-suite-fails",
    ],
)
def test_a_product_failure_lowers_its_own_metric(predicate, change, expected):
    metrics, _ = rb.build(as_record(_mutate(good_rows(), predicate, **change)), THRESHOLDS)
    assert metrics == {**GOOD, **expected}


def _without(predicate):
    return lambda rows: [r for r in rows if not predicate(r)]


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (_without(lambda r: r["file"] == FUZZ and r["host"] == "cursor"), "missing"),
        (_without(lambda r: r["function"] == "test_several_secrets_and_pii_are_all_masked"), "missing"),
        (lambda rows: [*rows, row(PROPS, "test_a_new_property", seed=SEED)], "unexpected"),
        (lambda rows: _mutate(rows, _hyp(PROPS), hypothesis={"valid_examples": MIN - 1}), "valid examples"),
        (lambda rows: _mutate(rows, _hyp(FUZZ), hypothesis={"valid_examples": MIN - 1}), "valid examples"),
        (lambda rows: _mutate(rows, _hyp(PROPS), hypothesis={"valid_examples": None}), "valid examples"),
        (lambda rows: _mutate(rows, _hyp(PROPS), hypothesis={"seed": SEED + 1}), "seed"),
        (lambda rows: _mutate(rows, _hyp(FUZZ), outcome="failed", hypothesis={"seed": None}), "seed"),
        (lambda rows: _mutate(rows, _hyp(PROPS), hypothesis={"database": True}), "database"),
        (lambda rows: _mutate(rows, _hyp(PROPS), hypothesis={"max_examples": MIN - 1}), "max_examples"),
        (
            lambda rows: _mutate(rows, lambda r: r["file"] == "tests/test_finding_cap.py", outcome="skipped"),
            "skipped",
        ),
        (
            lambda rows: _mutate(rows, lambda r: r["function"] == "test_a_budget_case", outcome="xfailed"),
            "xfail",
        ),
        (lambda rows: _mutate(rows, _hyp(PROPS), outcome="skipped"), "skipped"),
        (
            lambda rows: _mutate(rows, lambda r: r["file"] == FC and r["host"] == "codex", outcome="xpassed"),
            "xfail",
        ),
        (
            _without(
                lambda r: (
                    r["host"] == "copilot"
                    and r["function"] == "test_bad_arguments_fail_closed_before_reading"
                )
            ),
            "copilot has no test",
        ),
    ],
    ids=[
        "fuzz-target-lost-a-host",
        "property-lost",
        "property-gained",
        "too-few-property-examples",
        "too-few-fuzz-examples",
        "examples-unknown",
        "other-seed",
        "no-seed-even-when-failing",
        "example-database",
        "max-examples-low",
        "a-suite-skipped",
        "xfail-marked",
        "property-skipped",
        "xpassed",
        "host-lost-a-required-test",
    ],
)
def test_a_protocol_breach_in_the_record_is_refused(mutation, message):
    with pytest.raises(ev.ProtocolViolation, match=message):
        rb.build(as_record(mutation(good_rows())), THRESHOLDS)


def test_an_allowed_skip_is_named_and_counted(monkeypatch):
    name = "test_whole_file_case"
    rows = _mutate(
        good_rows(),
        lambda r: r["file"] == FC and r["function"] == name and r["host"] == "codex",
        outcome="skipped",
    )
    monkeypatch.setattr(rb, "ALLOWED_SKIPS", {f"{FC}::{name}": (1, "a reason")})
    metrics, details = rb.build(as_record(rows), THRESHOLDS)
    assert metrics == GOOD and details["skipped_or_xfail_marked"] == {f"{FC}::{name}": 1}


def test_claude_codes_deep_event_test_counts_for_claude_code_only():
    every = "test_every_host_fails_closed_on_a_deeper_event"
    own = "test_a_deeper_tool_call_is_denied_as_event_too_deep"
    rows = [
        r
        for r in good_rows()
        if (r["function"], r["host"]) != (every, "claude-code") and r["function"] != own
    ]
    rows.append(row("tests/hooks/test_hooks_depth.py", own))
    metrics, _ = rb.build(as_record(rows), THRESHOLDS)
    assert metrics["hosts_fail_closed"] == 4
    failed = _mutate(rows, lambda r: r["function"] == own, outcome="failed")
    metrics, details = rb.build(as_record(failed), THRESHOLDS)
    assert (
        metrics["hosts_fail_closed"] == 3
        and not details["fail_closed"]["hosts"]["claude-code"]["fail_closed"]
    )


def test_out_of_date_definitions_are_refused():
    with pytest.raises(ev.EvidenceDefinitionError, match="test_finding_cap.py"):
        rb.build(as_record([r for r in good_rows() if r["file"] != "tests/test_finding_cap.py"]), THRESHOLDS)
    other = {**THRESHOLDS, "enforcement": {"hosts": [*HOSTS, "windsurf"]}}
    with pytest.raises(ev.EvidenceDefinitionError, match="HOSTS"):
        rb.build(as_record(good_rows()), other)
    with pytest.raises(ev.EvidenceDefinitionError, match="hosts HOSTS does not"):
        rb.build(as_record([*good_rows(), row(FC, "test_whole_file_case", host="windsurf")]), THRESHOLDS)


def test_the_selection_runs_every_rule_and_whole_files_once():
    args = rb.selection(rb.all_rules())
    assert len(args) == len(set(args))
    for rule in rb.all_rules():
        whole = rule.file in args
        named = rule.functions and all(f"{rule.file}::{n}" in args for n in rule.functions.split("|"))
        assert whole or named, rule
        if whole:
            assert not any(a.startswith(rule.file + "::") for a in args), rule
    for file in rb.measured_files():
        assert (ROOT / "sdk" / file).is_file(), file


def test_every_named_test_function_exists_in_the_sdk():
    for rule in rb.all_rules():
        if rule.functions and rb.re.fullmatch(r"\w+(\|\w+)*", rule.functions):
            text = (ROOT / "sdk" / rule.file).read_text(encoding="utf-8")
            for name in rule.functions.split("|"):
                assert f"def {name}(" in text, (rule.file, name)


# --- robustness: the expected hosts, fuzz targets and properties, read from the SDK's files -----


def _is_given(decorator: ast.expr) -> bool:
    func = decorator.func if isinstance(decorator, ast.Call) else decorator
    return (isinstance(func, ast.Name) and func.id == "given") or (
        isinstance(func, ast.Attribute) and func.attr == "given"
    )


def _resolve(node: ast.expr, constants: dict[str, Any]) -> tuple[str, ...]:
    if isinstance(node, ast.Name) and node.id in constants:
        return tuple(constants[node.id])  # a tuple or list of names, or a dict's keys
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "sorted"
        and node.args
    ):
        return tuple(sorted(_resolve(node.args[0], constants)))
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(ast.literal_eval(node))
    raise AssertionError(f"cannot read the hosts statically ({ast.dump(node)[:80]}); update this test")


def given_tests(path: Path) -> dict[str, tuple[str, ...] | None]:
    """Each @given test in ``path`` and the hosts it is parametrized over (None if none)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    constants: dict[str, Any] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                constants[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    found: dict[str, tuple[str, ...] | None] = {}

    def visit(body: list[ast.stmt], prefix: str) -> None:
        # Test classes too (gate review 2, N3), and a test built by assignment
        # (`test_x = given(...)(f)`), which counts with no hosts it can be read for.
        for node in body:
            if isinstance(node, ast.ClassDef):
                visit(node.body, f"{prefix}{node.name}.")
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                if any(isinstance(n, ast.Call) and _is_given(n) for n in ast.walk(node.value)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            found[prefix + target.id] = None
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                _is_given(d) for d in node.decorator_list
            ):
                hosts = None
                for d in node.decorator_list:
                    if (
                        isinstance(d, ast.Call)
                        and isinstance(d.func, ast.Attribute)
                        and d.func.attr == "parametrize"
                        and d.args
                        and isinstance(d.args[0], ast.Constant)
                        and d.args[0].value == "host"
                    ):
                        hosts = _resolve(d.args[1], constants)
                found[prefix + node.name] = hosts

    visit(tree.body, "")
    return found


def _normal(targets) -> dict[str, tuple[str, ...] | None]:
    return {name: (tuple(sorted(hosts)) if hosts else None) for name, hosts in dict(targets).items()}


def test_the_expected_lists_match_the_sdks_suites():
    # Fails when a suite gains or loses a fuzz target, a property or a host, until
    # robustness.py names it too.
    assert tuple(THRESHOLDS["enforcement"]["hosts"]) == rb.HOSTS
    for file, targets in ((rb.FUZZ_FILE, rb.FUZZ_TARGETS), (rb.PROPERTY_FILE, rb.PROPERTIES)):
        assert _normal(given_tests(ROOT / "sdk" / file)) == _normal(targets), file
    assert len(rb.hypothesis_rows(rb.FUZZ_FILE, rb.FUZZ_TARGETS)) == 14
    assert len(rb.hypothesis_rows(rb.PROPERTY_FILE, rb.PROPERTIES)) == 4


@pytest.mark.parametrize(
    ("extra", "name"),
    [
        (
            "\n\nclass TestMore:\n    @given(st.binary())\n"
            "    def test_in_class(self, data):\n        pass\n",
            "TestMore.test_in_class",
        ),
        ("\n\ntest_assigned = seed(1)(given(st.binary())(lambda data: None))\n", "test_assigned"),
    ],
    ids=["in-a-class", "by-assignment"],
)
def test_the_static_reader_sees_a_target_in_a_class_or_by_assignment(tmp_path, extra, name):
    # Gate review 2, N3: the run refuses both; the drift test must too, one step earlier.
    source = (ROOT / "sdk" / rb.FUZZ_FILE).read_text(encoding="utf-8")
    planted = tmp_path / "test_fuzz_parsers.py"
    planted.write_text(source + extra)
    found = given_tests(planted)
    assert name in found
    assert _normal(found) != _normal(rb.FUZZ_TARGETS)


def test_a_step_that_cannot_start_is_a_protocol_breach(tmp_path):
    # Gate review 2, N2: a missing uv is not a product failure; nothing is measured.
    step = ev.Step("missing", [str(tmp_path / "no-such-uv"), "run"], tmp_path)
    with pytest.raises(ev.ProtocolViolation, match="could not run"):
        ev.run_step(step)
    out = ev.EVIDENCE_DIR / "robustness.json"
    out.write_text("{}")
    assert rb.main(["--uv", str(tmp_path / "no-such-uv"), "--out", str(out), "--work", str(tmp_path)]) == 2
    assert not out.exists()


def test_the_static_reader_sees_a_planted_new_target(tmp_path):
    source = (ROOT / "sdk" / rb.FUZZ_FILE).read_text(encoding="utf-8")
    planted = tmp_path / "test_fuzz_parsers.py"
    extra = (
        '\n\n@pytest.mark.parametrize("host", HOSTS)\n'
        "@given(st.binary())\n"
        "def test_new(host, data):\n"
        "    pass\n"
    )
    planted.write_text(source + extra)
    found = given_tests(planted)
    assert found["test_new"] == tuple(rb.HOSTS)
    assert _normal(found) != _normal(rb.FUZZ_TARGETS)


# --- robustness: main, with a fake run ----------------------------------------------------------


def fake_robustness(
    rows: list[dict[str, Any]] | None, *, status: int | None = None, raises=None, **change: Any
):
    ran: list[str] = []

    def runner(step: ev.Step) -> int:
        ran.append(step.name)
        assert step.env["GT_FUZZ_EXAMPLES"] == str(MIN) and "GT_FUZZ_SEED" in step.unset
        if raises is not None:
            raise raises
        failing = any(r["outcome"] in ("failed", "error") for r in rows or [])
        code = status if status is not None else (1 if failing else 0)
        write_run(step, rows, code, **change)
        return code

    runner.ran = ran  # type: ignore[attr-defined]
    return runner


def run_rb(tmp_path, runner, out: Path | None = None) -> tuple[int, Path]:
    argv = ["--work", str(tmp_path / "work"), "--uv", "uv"] + (["--out", str(out)] if out else [])
    return rb.main(argv, runner=runner), out or ev.EVIDENCE_DIR / "robustness.json"


def test_a_complete_run_writes_robustness_evidence(tmp_path):
    code, out = run_rb(tmp_path, fake_robustness(good_rows()))
    assert code == 0
    data = json.loads(out.read_text())
    assert data["metrics"] == GOOD and data["commit"] == SHA
    assert data["details"]["tests_python"] == "3.12.13"
    assert data["details"]["command"].startswith("uv run --frozen pytest")
    assert "--junitxml=<junit>" in data["details"]["command"]


def test_a_product_failure_writes_honest_evidence_and_exits_1(tmp_path):
    rows = _mutate(
        good_rows(), lambda r: r["function"] == DEADLINE and r["host"] == "codex", outcome="failed"
    )
    code, out = run_rb(tmp_path, fake_robustness(rows))
    assert code == 1
    data = json.loads(out.read_text())
    assert data["metrics"]["hosts_fail_closed"] == 3
    assert data["details"]["fail_closed"]["hosts"]["codex"]["fail_closed"] is False


BUDGET = "test_a_budget_case"


@pytest.mark.parametrize(
    "make",
    [
        lambda rows: fake_robustness(None),  # no record: the session never finished
        lambda rows: fake_robustness(rows, status=2),  # interrupted
        lambda rows: fake_robustness(rows, status=3),  # internal error
        lambda rows: fake_robustness(rows, xml=None),  # no JUnit XML
        lambda rows: fake_robustness(rows, xml=junit([("a", "passed")])),  # XML and record disagree
        lambda rows: fake_robustness(rows, record={"collected": len(rows) + 1}),  # an outcome missing
        lambda rows: fake_robustness(rows, record={"exitstatus": 1}),  # exit status differs
        lambda rows: fake_robustness(rows, record={"version": 1}),
        lambda rows: fake_robustness(rows, record={"deselected": 16}),
        lambda rows: fake_robustness(rows, record={"collect_skipped": 1}),
        lambda rows: fake_robustness(
            _mutate(rows, lambda r: r["function"] == BUDGET, function=f"test_x[{PLANTED}]")
        ),
        lambda rows: fake_robustness(
            _mutate(rows, lambda r: r["function"] == BUDGET, file=f"/etc/{PLANTED}.py")
        ),
        lambda rows: fake_robustness(_mutate(rows, lambda r: r["function"] == BUDGET, outcome="unknown")),
        lambda rows: fake_robustness(_mutate(rows, _hyp(PROPS), hypothesis={"valid_examples": 100})),
        lambda rows: fake_robustness(
            [r for r in rows if r["file"] != FUZZ or r["host"] in (None, "claude-code")]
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
        "old-record",
        "deselected",
        "module-skipped-whole",
        "unsafe-function-name",
        "unsafe-file-name",
        "unknown-outcome",
        "properties-at-100-examples",
        "fuzz-targets-deselected",
    ],
)
def test_a_protocol_breach_writes_no_robustness_evidence(tmp_path, capsys, evidence_dir, make):
    earlier = evidence_dir / "robustness.json"
    earlier.write_text("{}")
    code, _ = run_rb(tmp_path, make(good_rows()))
    assert code == 2 and not earlier.exists()
    assert PLANTED not in capsys.readouterr().err


@pytest.mark.parametrize(
    "error", [FileNotFoundError("/nonexistent/uv"), KeyboardInterrupt()], ids=["crash", "interrupt"]
)
def test_a_crashed_robustness_run_leaves_no_evidence(tmp_path, evidence_dir, error):
    earlier = evidence_dir / "robustness.json"
    earlier.write_text("{}")
    with pytest.raises(type(error)):
        run_rb(tmp_path, fake_robustness(good_rows(), raises=error))
    assert list(evidence_dir.iterdir()) == []


def test_robustness_refuses_an_existing_output_elsewhere_and_a_dirty_tree(tmp_path, monkeypatch):
    out = tmp_path / "kept.json"
    out.write_text("keep")
    runner = fake_robustness(good_rows())
    assert run_rb(tmp_path, runner, out=out)[0] == 2 and runner.ran == [] and out.read_text() == "keep"

    def dirty(root=None):
        raise ev.ProtocolViolation("the checkout has 2 uncommitted or untracked paths")

    monkeypatch.setattr(ev, "checkout", dirty)
    runner = fake_robustness(good_rows())
    assert run_rb(tmp_path, runner)[0] == 2 and runner.ran == []


def test_an_out_of_date_definition_writes_nothing_and_exits_3(tmp_path):
    rows = [r for r in good_rows() if r["file"] != "tests/test_json_tools.py"]
    code, out = run_rb(tmp_path, fake_robustness(rows))
    assert code == 3 and not out.exists()


def test_a_host_parameter_that_is_not_a_host_name_is_dropped(tmp_path):
    rows = good_rows() + [row(FC, "test_odd_param", host=PLANTED)]
    code, out = run_rb(tmp_path, fake_robustness(rows))
    assert code == 0 and PLANTED not in out.read_text()


def test_an_interpreter_version_that_is_not_one_is_dropped(tmp_path):
    code, out = run_rb(tmp_path, fake_robustness(good_rows(), record={"python": f"3.12 {PLANTED}"}))
    assert code == 0 and json.loads(out.read_text())["details"]["tests_python"] == ""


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


def run_plugin(
    tmp_path: Path, *extra: str, files: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess, Path, Path]:
    project = tmp_path / "project"
    (project / "tests").mkdir(parents=True)
    (project / "pytest.ini").write_text("[pytest]\n")
    for name, text in (files or {"test_sample.py": SAMPLE.format(planted=PLANTED)}).items():
        (project / "tests" / name).write_text(text)
    record_path, xml = tmp_path / "record.json", tmp_path / "junit.xml"
    env = {
        **os.environ,
        "PYTHONPATH": str(ev.PLUGIN_DIR),
        ev.RECORD_ENV: str(record_path),
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": str(tmp_path / "home"),
    }
    for name in ("XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        env[name] = str(tmp_path / "home" / name.lower())
    for name in ev.UNSET_FOR_PYTEST:
        env.pop(name, None)
    argv = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "-p",
        ev.PLUGIN,
        f"--junitxml={xml}",
    ]
    proc = subprocess.run(
        [*argv, "tests", *extra], cwd=project, env=env, capture_output=True, text=True, timeout=300
    )
    return proc, record_path, xml


def test_the_plugin_records_outcomes_and_hosts_but_never_values(tmp_path):
    proc, record_path, xml = run_plugin(tmp_path)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert PLANTED not in record_path.read_text()
    found = ev.read_record(record_path)
    outcomes = {(r.function, r.host, r.outcome) for r in found.results}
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
    assert len(found.results) == 9 and all(r.file == "tests/test_sample.py" for r in found.results)
    assert found.python == platform.python_version()
    # The same run's JUnit XML agrees, and what evidence takes from it holds no planted text.
    checked, counts = ev.check_run(1, record_path, xml)
    assert counts.as_dict() == {"cases": 9, "passed": 5, "failed_or_errored": 2, "skipped_or_xfailed": 2}
    with pytest.raises(ev.ProtocolViolation, match="test_skip"):  # the skip and xfail are breaches
        ev.check_skips(checked.results, {})
    allowed = {"tests/test_sample.py::test_skip": 1, "tests/test_sample.py::test_xfail": 1}
    skipped = ev.check_skips(checked.results, allowed)
    evidence = json.dumps(
        {"skipped": skipped, "counts": counts.as_dict(), "tally": ev.tally(checked.results)}
    )
    assert PLANTED not in evidence


def test_the_plugin_records_deselection_and_whole_module_skips(tmp_path):
    proc, record_path, _ = run_plugin(tmp_path, "--deselect", "tests/test_sample.py::test_fails")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    with pytest.raises(ev.ProtocolViolation, match="1 tests were deselected"):
        ev.read_record(record_path)
    files = {
        "test_a.py": "def test_a():\n    pass\n",
        "test_gone.py": "import pytest\npytest.importorskip('no_such_module_for_gt_evidence')\n",
    }
    proc, record_path, _ = run_plugin(tmp_path / "second", files=files)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    with pytest.raises(ev.ProtocolViolation, match="1 modules were skipped whole"):
        ev.read_record(record_path)


def test_a_session_stopped_early_leaves_an_incomplete_record(tmp_path):
    proc, record_path, _ = run_plugin(tmp_path, "-x")
    assert proc.returncode == 1
    with pytest.raises(ev.IncompleteResult, match="collected"):
        ev.read_record(record_path)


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
    assert plugin._summarise(stats) == {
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


# --- the workflows and the repository -------------------------------------------------------------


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
        assert job["needs"] == "plan" and job["if"] == "github.event_name != 'schedule'"
        assert job["runs-on"] == "ubuntu-latest" and "continue-on-error" not in job
        steps = job["steps"]
        assert "ref" not in steps[0]["with"], "the run's own commit"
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
    assert gate["if"] == "${{ !cancelled() && github.event_name != 'schedule' }}"
    downloads = [s for s in gate["steps"] if s.get("uses", "").startswith("actions/download-artifact@")]
    # Only the artifacts of the jobs this gate needs (wave 2 review 1: other evidence of the
    # run may still be on its way, and gate.py refuses a file that records a failure).
    assert [d["with"] for d in downloads] == [
        {"name": f"evidence-{dimension.replace('_', '-')}", "path": "${{ runner.temp }}/run-evidence"}
        for dimension, _ in EVIDENCE_JOBS.values()
    ]
    score = gate["steps"][-1]["run"]
    assert score.count("--wave 1") == 1 and '--evidence-dir "$RUNNER_TEMP/run-evidence"' in score
    assert 'exit "$status"' in score and "|| true" not in score
    assert "gates/evidence" not in score, "the committed evidence must not be scored as this run's"
    assert workflow["permissions"] == {"contents": "read"}
    assert all("permissions" not in job for job in (gate, *[workflow["jobs"][j] for j in EVIDENCE_JOBS]))


def test_no_evidence_file_is_committed():
    # Evidence comes from the run being gated: gates/evidence/*.json stays gitignored.
    assert "gates/evidence/*.json" in (ROOT / ".gitignore").read_text().splitlines()
    listed = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "gates/evidence"], capture_output=True, text=True, check=False
    )
    if listed.returncode == 0:  # outside a git checkout there is nothing to list
        assert listed.stdout.split() == ["gates/evidence/.gitkeep"]
