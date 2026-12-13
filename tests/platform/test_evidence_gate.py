"""scripts/evidence/gate.py: a gate is scored only on evidence that all names the clean,
checked-out commit (gate evidence review 2, N1). Each guard fails on a planted mix."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path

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


gate = _load("gt_evidence_gate", EVIDENCE / "gate.py")
SHA = "ef" * 20
TODAY = dt.date.today().isoformat()
WAVE1 = {
    "code_quality": {"tests_passed": 10, "tests_failed": 0, "typecheck_ok": True, "lint_ok": True},
    "detection": {
        "secret_formats_caught_default": 10,
        "secret_formats_total": 10,
        "disguises_caught_default": 10,
        "disguises_total": 10,
        "pii_cases_caught_default": 10,
        "pii_cases_total": 10,
        "benign_false_positives": 0,
        "real_file_blocking_per_100k_lines": 0.0,
    },
    "robustness": {
        "large_input_ok": True,
        "hosts_fail_closed": 4,
        "hosts_total": 4,
        "fuzz_ok": True,
        "property_tests_ok": True,
    },
}


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path) -> Path:
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    directory = tmp_path / "evidence"
    directory.mkdir()
    return directory


def write(directory: Path, name: str, metrics: dict, commit: str = SHA) -> Path:
    path = directory / f"{name}.json"
    path.write_text(json.dumps({"measured_on": TODAY, "commit": commit, "metrics": metrics, "details": {}}))
    return path


def run(directory: Path, capsys, wave: int = 1) -> tuple[int, str, str]:
    code = gate.main(["--wave", str(wave), "--evidence-dir", str(directory)])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_one_commits_evidence_is_scored(isolated, capsys):
    for name, metrics in WAVE1.items():
        write(isolated, name, metrics)
    code, out, _ = run(isolated, capsys)
    assert code == 0 and "Gate wave1: PASS" in out


def test_a_failing_gate_on_one_commit_exits_1(isolated, capsys):
    for name, metrics in WAVE1.items():
        # A low score with no product failure in it: detection misses formats.
        low = {**metrics, "secret_formats_caught_default": 1}
        write(isolated, name, low if name == "detection" else metrics)
    code, out, _ = run(isolated, capsys)
    assert code == 1 and "Gate wave1: FAIL" in out


def test_evidence_from_another_commit_is_not_scored(isolated, capsys):
    # The review's repro: two files at HEAD, one re-measured elsewhere, which alone passes.
    for name, metrics in WAVE1.items():
        write(isolated, name, metrics, commit=SHA if name != "robustness" else "0" * 40)
    code, out, err = run(isolated, capsys)
    assert code == 2 and out == ""
    assert "robustness.json: a different commit, '000000000000'" in err
    assert "the evidence files name different commits" in err and "missing" not in err


def test_a_stray_dimension_from_another_commit_is_not_scored(isolated, capsys):
    for name, metrics in WAVE1.items():
        write(isolated, name, metrics)
    write(
        isolated,
        "docs",
        {"quickstarts_tested": 5, "hosts_supported": 5, "security_model_page": True},
        "1" * 40,
    )
    code, out, _ = run(isolated, capsys)
    assert code == 2 and out == ""


def test_a_dimension_the_gate_needs_must_have_a_file(isolated, capsys):
    for name, metrics in WAVE1.items():
        if name != "detection":
            write(isolated, name, metrics)
    code, out, err = run(isolated, capsys)
    assert code == 2 and "detection: missing: no evidence file" in err and out == ""
    assert "evidence is missing for a dimension the gate must measure" in err
    assert "different commits" not in err


def test_a_dirty_checkout_scores_nothing(isolated, capsys, monkeypatch):
    for name, metrics in WAVE1.items():
        write(isolated, name, metrics)

    def dirty(root=ev.ROOT):
        raise ev.ProtocolViolation("the checkout has 2 uncommitted or untracked paths")

    monkeypatch.setattr(ev, "checkout", dirty)
    code, out, _ = run(isolated, capsys)
    assert code == 2 and out == ""


def test_a_linked_or_unreadable_file_is_refused(isolated, capsys, tmp_path):
    for name, metrics in WAVE1.items():
        write(isolated, name, metrics)
    real = write(tmp_path, "elsewhere", WAVE1["robustness"])
    (isolated / "robustness.json").unlink()
    (isolated / "robustness.json").symlink_to(real)
    assert run(isolated, capsys)[0] == 2
    (isolated / "robustness.json").unlink()
    (isolated / "robustness.json").write_text("not json")
    assert run(isolated, capsys)[0] == 2


@pytest.mark.parametrize(
    ("name", "metrics", "details"),
    [
        ("enforcement", {"matrix": {}}, {"product_failures": ["claude-code tool_args: 1 result(s) failed"]}),
        ("code_quality", {**WAVE1["code_quality"], "tests_failed": 2}, {}),
        ("robustness", {**WAVE1["robustness"], "hosts_fail_closed": 3}, {}),
        ("platform", {"cells_green": 11, "cells_required": 12}, {}),
        (
            "install",
            {"install_to_block_seconds": {}, "no_python_required": False},
            {"product_failures": ["x"]},
        ),
    ],
    ids=["enforcement-leak", "a-failed-test", "a-host-fails-open", "a-red-cell", "install"],
)
def test_no_gate_passes_on_evidence_that_records_a_product_failure(isolated, capsys, name, metrics, details):
    # Wave 2 review 1, S1: honest evidence of a failure scores, but no gate passes on it,
    # even where the score would (the reviewer's repro: one leaking verified cell, 6.1).
    for dimension, good in WAVE1.items():
        write(isolated, dimension, good)
    path = write(isolated, name, metrics)
    data = json.loads(path.read_text())
    data["details"] = details
    path.write_text(json.dumps(data))
    code, out, err = run(isolated, capsys)
    assert code == 2 and out == ""
    assert f"{name}.json records a product failure" in err and "no gate passes on it" in err


def test_a_malformed_failure_list_is_refused(isolated, capsys):
    for dimension, good in WAVE1.items():
        write(isolated, dimension, good)
    path = isolated / "robustness.json"
    data = json.loads(path.read_text())
    data["details"] = {"product_failures": "none"}
    path.write_text(json.dumps(data))
    code, _, err = run(isolated, capsys)
    assert code == 2 and "cannot be read" in err


def test_metric_failures_read_each_dimension():
    assert ev.metric_failures(
        "code_quality", {"tests_failed": 0, "typecheck_ok": True, "lint_ok": False}
    ) == ["lint failed"]
    assert ev.metric_failures("docs", {"security_model_page": False})
    assert ev.metric_failures("detection", {"benign_false_positives": 3}) == []
    assert ev.metric_failures("platform", {"cells_green": 12, "cells_required": 12}) == []
