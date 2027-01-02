"""Tests for the platform-level gate scripts (readiness score, protected paths, version)."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rs = _load("readiness_score")
pp = _load("check_protected_paths")
cv = _load("check_version")

TODAY = dt.date(2026, 11, 29)


@pytest.fixture
def thresholds():
    return rs.load_toml(ROOT / "gates" / "thresholds.toml")


@pytest.fixture
def baseline():
    return rs.load_toml(ROOT / "gates" / "baseline.toml")


def write_evidence(directory: Path, name: str, metrics: dict, measured_on: str = "2026-11-29") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.json").write_text(json.dumps({"measured_on": measured_on, "commit": "abc", "metrics": metrics}))


# --- readiness score -------------------------------------------------------------------


def test_baseline_reproduces_the_gap_analysis_score(thresholds, baseline, tmp_path):
    report = rs.compute(thresholds, baseline, tmp_path, TODAY)
    assert report.total == pytest.approx(3.8)
    assert all(d.source == "baseline" for d in report.dimensions)


def test_weights_cover_every_dimension_and_sum_to_one(thresholds):
    weights = thresholds["score"]["weights"]
    assert set(weights) == set(rs.DIMENSIONS)
    assert sum(weights.values()) == pytest.approx(1.0)


def test_every_gate_names_known_dimensions(thresholds):
    for gate in thresholds["gates"].values():
        assert set(gate.get("min_dimension", {})) <= set(rs.DIMENSIONS)
        assert set(gate.get("must_measure", [])) <= set(rs.DIMENSIONS)


def test_wave1_gate_fails_on_baseline_alone(thresholds, baseline, tmp_path):
    report = rs.check_gate(rs.compute(thresholds, baseline, tmp_path, TODAY), thresholds, 1)
    assert report.gate_passed is False
    assert any("still on the baseline" in f for f in report.gate_failures)


def test_measured_detection_uses_the_formula(thresholds, baseline, tmp_path):
    write_evidence(
        tmp_path,
        "detection",
        {
            "secret_formats_caught_default": 20,
            "secret_formats_total": 29,
            "disguises_caught_default": 4,
            "disguises_total": 4,
            "pii_cases_caught_default": 5,
            "pii_cases_total": 12,
            "benign_false_positives": 0,
            "real_file_blocking_per_100k_lines": 0.4,
        },
    )
    report = rs.compute(thresholds, baseline, tmp_path, TODAY)
    detection = next(d for d in report.dimensions if d.name == "detection")
    assert detection.source == "measured"
    assert detection.score == pytest.approx(10 * (0.45 * 20 / 29 + 0.20 + 0.20 * 5 / 12 + 0.15), abs=0.01)


def test_a_benign_false_positive_costs_the_clean_share(thresholds, baseline, tmp_path):
    base = {
        "secret_formats_caught_default": 29,
        "secret_formats_total": 29,
        "disguises_caught_default": 4,
        "disguises_total": 4,
        "pii_cases_caught_default": 12,
        "pii_cases_total": 12,
        "real_file_blocking_per_100k_lines": 0.0,
    }
    write_evidence(tmp_path, "detection", {**base, "benign_false_positives": 0})
    clean = rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[1].score
    write_evidence(tmp_path, "detection", {**base, "benign_false_positives": 1})
    noisy = rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[1].score
    assert clean == 10.0 and noisy == pytest.approx(8.5)
    write_evidence(
        tmp_path,
        "detection",
        {**base, "benign_false_positives": 0, "real_file_blocking_per_100k_lines": 1.5},
    )
    over_limit = rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[1].score
    assert over_limit == pytest.approx(8.5)


def test_stale_evidence_falls_back_to_baseline(thresholds, baseline, tmp_path):
    write_evidence(tmp_path, "platform", {"cells_green": 9, "cells_required": 9}, measured_on="2026-09-01")
    report = rs.compute(thresholds, baseline, tmp_path, TODAY)
    platform = next(d for d in report.dimensions if d.name == "platform")
    assert platform.source == "baseline" and platform.score == 4.0


def test_malformed_evidence_is_an_error_not_a_silent_baseline(thresholds, baseline, tmp_path):
    write_evidence(tmp_path, "platform", {"cells_green": 9})
    with pytest.raises(rs.EvidenceError):
        rs.compute(thresholds, baseline, tmp_path, TODAY)


def test_enforcement_tiers_and_unknown_tier(thresholds, baseline, tmp_path):
    full = {"prompt": "verified", "file_read": "verified", "tool_args": "verified", "tool_output": "verified"}
    write_evidence(tmp_path, "enforcement", {"matrix": dict.fromkeys(thresholds["enforcement"]["hosts"], full)})
    assert rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[2].score == 10.0
    write_evidence(tmp_path, "enforcement", {"matrix": {"codex": {"prompt": "probably"}}})
    with pytest.raises(rs.EvidenceError):
        rs.compute(thresholds, baseline, tmp_path, TODAY)


@pytest.mark.parametrize(("age", "score"), [(29, 10.0), (30, 6.0), (31, 2.0)])
def test_verified_host_evidence_expires_at_30_days(thresholds, baseline, tmp_path, age, score):
    # Acceptance C07: a verified entry counts as contract-tested from day 30, with its contract
    # test recorded; the contract evidence counts until it is older than 30 days (then the
    # baseline's 2.0).
    day = (TODAY - dt.timedelta(days=age)).isoformat()
    hosts = thresholds["enforcement"]["hosts"]
    matrix = dict.fromkeys(hosts, dict.fromkeys(rs.ENFORCEMENT_CHANNELS, "verified"))
    contract = dict.fromkeys(hosts, dict.fromkeys(rs.ENFORCEMENT_CHANNELS, day))
    write_evidence(tmp_path, "enforcement", {"matrix": matrix, "contract_tested_on": contract}, day)
    assert rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[2].score == score


@pytest.mark.parametrize("recorded", [True, False], ids=["contract-test-recorded", "no-contract-test"])
@pytest.mark.parametrize("age", [29, 30, 31])
def test_expired_host_evidence_keeps_contract_credit_only_with_its_contract_test(
    thresholds, baseline, tmp_path, age, recorded
):
    # Acceptance C07, round 2: from day 30 a verified entry gets the contract-tested 0.6 only
    # when a contract test of that same entry is recorded; without one it gets nothing.
    hosts = thresholds["enforcement"]["hosts"]
    old = (TODAY - dt.timedelta(days=age)).isoformat()
    metrics = {
        "matrix": dict.fromkeys(hosts, dict.fromkeys(rs.ENFORCEMENT_CHANNELS, "verified")),
        "verified_on": dict.fromkeys(hosts, dict.fromkeys(rs.ENFORCEMENT_CHANNELS, old)),
    }
    if recorded:
        metrics["contract_tested_on"] = dict.fromkeys(hosts, dict.fromkeys(rs.ENFORCEMENT_CHANNELS, TODAY.isoformat()))
    write_evidence(tmp_path, "enforcement", metrics)
    expected = 10.0 if age < 30 else 6.0 if recorded else 0.0
    assert rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[2].score == expected


def test_only_the_expired_verified_entry_loses_its_credit(thresholds, baseline, tmp_path):
    # Expired at 30 days: claude-code's prompt with its contract test (0.6), copilot's without
    # one (0); codex's prompt at 29 days stays verified. A contract test 31 days old does not
    # qualify (cursor's prompt).
    matrix = {h: dict.fromkeys(rs.ENFORCEMENT_CHANNELS, "contract-tested") for h in thresholds["enforcement"]["hosts"]}
    for host in matrix:
        matrix[host]["prompt"] = "verified"
    verified_on = {
        "claude-code": {"prompt": "2026-10-30"},
        "codex": {"prompt": "2026-10-31"},
        "copilot": {"prompt": "2026-10-30"},
        "cursor": {"prompt": "2026-10-30"},
    }
    contract = {"claude-code": {"prompt": "2026-11-29"}, "cursor": {"prompt": "2026-10-29"}}
    write_evidence(tmp_path, "enforcement", {"matrix": matrix, "verified_on": verified_on, "contract_tested_on": contract})
    score = rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[2].score
    assert score == pytest.approx(round(10 * 0.25 * (12 * 0.6 + 1.0 + 0.6) / 4, 2))


@pytest.mark.parametrize("verified_on", ["2026-11-01", {"codex": {"prompt": "2099-01-01"}}, {"codex": {"prompt": "soon"}}])
def test_malformed_verified_dates_are_an_error(thresholds, baseline, tmp_path, verified_on):
    matrix = {"codex": {"prompt": "verified"}}
    write_evidence(tmp_path, "enforcement", {"matrix": matrix, "verified_on": verified_on})
    with pytest.raises(rs.EvidenceError):
        rs.compute(thresholds, baseline, tmp_path, TODAY)


@pytest.mark.parametrize("contract", ["2026-11-01", {"codex": {"prompt": "2099-01-01"}}, {"codex": {"prompt": "soon"}}])
def test_malformed_contract_test_dates_are_an_error(thresholds, baseline, tmp_path, contract):
    metrics = {"matrix": {"codex": {"prompt": "verified"}}, "verified_on": {"codex": {"prompt": "2026-10-01"}}}
    write_evidence(tmp_path, "enforcement", {**metrics, "contract_tested_on": contract})
    with pytest.raises(rs.EvidenceError):
        rs.compute(thresholds, baseline, tmp_path, TODAY)


def test_code_quality_tops_out_at_8_without_mutation(thresholds, baseline, tmp_path):
    write_evidence(tmp_path, "code_quality", {"tests_passed": 2550, "tests_failed": 0, "typecheck_ok": True, "lint_ok": True})
    assert rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions[0].score == 8.0


OSES = ("linux", "macos", "windows")
STRONG = {
    "code_quality": {"tests_passed": 9, "tests_failed": 0, "typecheck_ok": True, "lint_ok": True, "mutation_score": 0.9},
    "detection": {
        "secret_formats_caught_default": 29,
        "secret_formats_total": 29,
        "disguises_caught_default": 4,
        "disguises_total": 4,
        "pii_cases_caught_default": 12,
        "pii_cases_total": 12,
        "benign_false_positives": 0,
        "real_file_blocking_per_100k_lines": 0.0,
    },
    "robustness": {"large_input_ok": True, "hosts_fail_closed": 4, "hosts_total": 4, "fuzz_ok": True, "property_tests_ok": True},
    "platform": {"cells_green": 9, "cells_required": 9},
    "release_security": dict.fromkeys(rs.RELEASE_CHECKS, True),
    "docs": {"quickstarts_tested": 4, "hosts_supported": 4, "security_model_page": True},
    "distribution": {"channels_published": 3, "channels_planned": 3},
}


def wave4(thresholds, baseline, directory: Path, seconds: dict) -> rs.Report:
    """The Wave 4 gate on strong evidence for every dimension and these first-block times."""
    for name, metrics in STRONG.items():
        write_evidence(directory, name, metrics)
    verified = dict.fromkeys(rs.ENFORCEMENT_CHANNELS, "verified")
    write_evidence(directory, "enforcement", {"matrix": dict.fromkeys(thresholds["enforcement"]["hosts"], verified)})
    write_evidence(directory, "install", {"install_to_block_seconds": seconds, "no_python_required": True})
    return rs.check_gate(rs.compute(thresholds, baseline, directory, TODAY), thresholds, 4)


def test_wave4_passes_a_first_block_under_300_seconds_on_every_os(thresholds, baseline, tmp_path):
    report = wave4(thresholds, baseline, tmp_path, dict.fromkeys(OSES, 299.9))
    assert report.gate_passed, report.gate_failures
    # The other Wave 4 requirements stay: the overall threshold and the protected minima.
    gate = thresholds["gates"]["wave4"]
    assert gate["min_total"] == 8.0 and set(gate["must_measure"]) == set(rs.DIMENSIONS)
    assert gate["min_dimension"] == {"detection": 7.0, "enforcement": 7.0, "robustness": 7.0, "install": 7.0, "release_security": 7.0}


@pytest.mark.parametrize("seconds", [300, 301, None], ids=["300", "301", "missing"])
@pytest.mark.parametrize("os_name", OSES)
def test_wave4_blocks_a_strong_release_without_a_quick_first_block_on_one_os(thresholds, baseline, tmp_path, os_name, seconds):
    # Acceptance D03 / D12: one OS at 300 s, 301 s or unmeasured blocks the release, named.
    times = {name: 120.0 for name in OSES if name != os_name or seconds is not None}
    if seconds is not None:
        times[os_name] = seconds
    report = wave4(thresholds, baseline, tmp_path, times)
    assert report.total >= 8.0 and report.gate_passed is False
    assert len(report.gate_failures) == 1 and os_name in report.gate_failures[0], report.gate_failures
    assert rs.score_install({"install_to_block_seconds": times, "no_python_required": True}, thresholds) == pytest.approx(7 * 2 / 3 + 3, abs=0.01)


def test_cli_exit_codes(tmp_path):
    assert rs.main(["--evidence-dir", str(tmp_path), "--today", "2026-11-29"]) == 0
    assert rs.main(["--evidence-dir", str(tmp_path), "--today", "2026-11-29", "--wave", "1"]) == 1


# --- protected paths --------------------------------------------------------------------

CODEOWNERS = """
/VERSION        @owner
/.github/       @owner
/gates/         @owner
/sdk/evaluation/ @owner @second
"""


def review(login: str, state: str, sha: str, at: str = "2026-11-29T10:00:00Z") -> dict:
    return {"user": {"login": login}, "state": state, "commit_id": sha, "submitted_at": at}


def test_unprotected_change_passes_without_review():
    rules = pp.parse_codeowners(CODEOWNERS)
    assert pp.evaluate(rules, ["sdk/src/guardtrellis/guard.py"], [], "h1") == []


def test_protected_change_needs_owner_approval_on_head():
    rules = pp.parse_codeowners(CODEOWNERS)
    changed = ["gates/thresholds.toml"]
    assert pp.evaluate(rules, changed, [], "h1")
    assert pp.evaluate(rules, changed, [review("owner", "APPROVED", "h0")], "h1"), "stale approval must not count"
    assert pp.evaluate(rules, changed, [review("someone", "APPROVED", "h1")], "h1"), "non-owner must not count"
    assert pp.evaluate(rules, changed, [review("Owner", "APPROVED", "h1")], "h1") == []


def test_later_changes_requested_cancels_approval():
    rules = pp.parse_codeowners(CODEOWNERS)
    reviews = [
        review("owner", "APPROVED", "h1", "2026-11-29T10:00:00Z"),
        review("owner", "CHANGES_REQUESTED", "h1", "2026-11-29T11:00:00Z"),
    ]
    assert pp.evaluate(rules, ["VERSION"], reviews, "h1")


def test_any_listed_owner_satisfies_a_multi_owner_rule():
    rules = pp.parse_codeowners(CODEOWNERS)
    assert pp.evaluate(rules, ["sdk/evaluation/run.py"], [review("second", "APPROVED", "h1")], "h1") == []


def test_renames_out_of_a_protected_path_are_caught():
    files = [{"filename": "sdk/old_gates.toml", "previous_filename": "gates/thresholds.toml"}]
    rules = pp.parse_codeowners(CODEOWNERS)
    assert pp.evaluate(rules, pp.changed_paths(files), [], "h1")


def test_repo_codeowners_protects_the_gate_files():
    rules = pp.parse_codeowners((ROOT / ".github" / "CODEOWNERS").read_text())
    for path in [
        "VERSION",
        "gates/thresholds.toml",
        "scripts/readiness_score.py",
        "scripts/check_protected_paths.py",
        ".github/workflows/ci.yml",
        "docs/spec/decision-table.md",
        "sdk/tests/contracts/test_protocol.py",
        "sdk/evaluation/run.py",
    ]:
        assert pp.owning_rule(rules, path) is not None, path
    assert pp.owning_rule(rules, "sdk/src/guardtrellis/guard.py") is None
    assert rules[0].pattern == pp.CATCH_ALL, "the catch-all must come first"


def test_the_catch_all_owner_line_protects_nothing():
    rules = pp.parse_codeowners("* @a @b\n/gates/ @a @b\n")
    assert pp.owning_rule(rules, "sdk/src/guardtrellis/guard.py") is None
    assert pp.owning_rule(rules, "gates/thresholds.toml").pattern == "/gates/"
    assert pp.evaluate(rules, ["README.md"], [], "f" * 40) == []


# --- version ----------------------------------------------------------------------------


def test_repo_versions_agree():
    assert cv.main(ROOT) == 0


def test_version_mismatch_is_reported(tmp_path):
    (tmp_path / "sdk").mkdir()
    (tmp_path / "VERSION").write_text("0.3.0\n")
    (tmp_path / "sdk" / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "0.2.1"\n')
    assert cv.main(tmp_path) == 1


# --- review fixes: evidence validation ------------------------------------------------------

DETECTION_OK = {
    "secret_formats_caught_default": 20,
    "secret_formats_total": 29,
    "disguises_caught_default": 4,
    "disguises_total": 4,
    "pii_cases_caught_default": 5,
    "pii_cases_total": 12,
    "benign_false_positives": 0,
    "real_file_blocking_per_100k_lines": 0.0,
}


@pytest.mark.parametrize(
    "metrics",
    [
        {**DETECTION_OK, "secret_formats_caught_default": float("nan")},
        {**DETECTION_OK, "secret_formats_caught_default": 30, "secret_formats_total": 10},
        {**DETECTION_OK, "benign_false_positives": None},
        {**DETECTION_OK, "benign_false_positives": -1},
        {**DETECTION_OK, "disguises_total": True},
        {k: v for k, v in DETECTION_OK.items() if k != "real_file_blocking_per_100k_lines"},
    ],
    ids=["nan", "hit-above-total", "null", "negative", "bool-as-number", "real-files-not-measured"],
)
def test_gameable_or_malformed_metrics_are_rejected(thresholds, baseline, tmp_path, metrics):
    (tmp_path / "detection.json").write_text(
        json.dumps({"measured_on": "2026-11-29", "metrics": metrics}, allow_nan=True)
    )
    with pytest.raises(rs.EvidenceError):
        rs.compute(thresholds, baseline, tmp_path, TODAY)


def test_future_dated_evidence_is_rejected(thresholds, baseline, tmp_path):
    write_evidence(tmp_path, "detection", DETECTION_OK, measured_on="2099-01-01")
    with pytest.raises(rs.EvidenceError):
        rs.compute(thresholds, baseline, tmp_path, TODAY)


def test_enforcement_counts_every_supported_host(thresholds, baseline, tmp_path):
    full = {"prompt": "verified", "file_read": "verified", "tool_args": "verified", "tool_output": "verified"}
    write_evidence(tmp_path, "enforcement", {"matrix": {"claude-code": full}})
    score = next(d for d in rs.compute(thresholds, baseline, tmp_path, TODAY).dimensions if d.name == "enforcement")
    assert score.score == 2.5, "one verified host out of four must not score 10"
    write_evidence(tmp_path, "enforcement", {"matrix": {"claude-code": full, "made-up-host": full}})
    with pytest.raises(rs.EvidenceError):
        rs.compute(thresholds, baseline, tmp_path, TODAY)


def test_cli_reports_malformed_evidence_with_exit_2(tmp_path):
    (tmp_path / "platform.json").write_text(json.dumps({"measured_on": "2026-11-29", "metrics": {"cells_green": None, "cells_required": 3}}))
    assert rs.main(["--evidence-dir", str(tmp_path), "--today", "2026-11-29"]) == 2


def test_wave2_enforcement_gate_is_reachable_with_contract_tests():
    t = rs.load_toml(ROOT / "gates" / "thresholds.toml")
    contract = "contract-tested"
    # Each host's channels that its hooks can cover at all (docs/spec/host-capabilities.md).
    matrix = {
        "claude-code": dict.fromkeys(["prompt", "file_read", "tool_args", "tool_output"], contract),
        "codex": dict.fromkeys(["prompt", "tool_args", "tool_output"], contract),
        "copilot": dict.fromkeys(["file_read", "tool_args", "tool_output"], contract),
        "cursor": dict.fromkeys(["prompt", "file_read", "tool_args", "tool_output"], contract),
    }
    assert rs.score_enforcement({"matrix": matrix}, t) >= t["gates"]["wave2"]["min_dimension"]["enforcement"]


# --- review fixes: protected paths ------------------------------------------------------------


def test_empty_or_truncated_file_lists_fail_closed():
    with pytest.raises(pp.CheckError):
        pp.changed_paths([])
    with pytest.raises(pp.CheckError):
        pp.changed_paths([{"filename": f"f{i}"} for i in range(3000)])
    with pytest.raises(pp.CheckError):
        pp.changed_paths([{"filename": "a"}], expected_count=2)
    assert pp.changed_paths([{"filename": "a"}], expected_count=1) == ["a"]


def test_cli_fails_closed_on_empty_file_list(tmp_path):
    (tmp_path / "files.json").write_text("[]")
    (tmp_path / "reviews.json").write_text("[]")
    assert pp.main(["--files", str(tmp_path / "files.json"), "--reviews", str(tmp_path / "reviews.json"), "--head-sha", "h1"]) == 2


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("gates", "gates/thresholds.toml", True),
        ("gates", "sdk/gates/x.toml", True),
        ("gates/", "gates", False),
        ("/gates/", "gates/x", True),
        ("/gates/", "sdk/gates/x", False),
        ("docs/spec/", "docs/spec/a.md", True),
        ("docs/spec/", "x/docs/spec/a.md", False),
        ("*.toml", "gates/thresholds.toml", True),
        ("/VERSION", "VERSION", True),
        ("/VERSION", "sdk/VERSION", False),
        ("/sdk/tests/conftest.py", "sdk/tests/conftest.py", True),
        ("/scripts/", "scripts", False),
    ],
)
def test_codeowners_patterns_follow_github_semantics(pattern, path, expected):
    assert pp.Rule(pattern, ("o",)).matches(path) is expected


def test_team_owners_never_match_a_user_approval():
    # GitHub logins cannot contain "/", so a team owner can never be satisfied: fail closed.
    rules = pp.parse_codeowners("/gates/ @guardtrellis/maintainers\n")
    for login in ("maintainers", "guardtrellis", "omkar"):
        assert pp.evaluate(rules, ["gates/a.toml"], [review(login, "APPROVED", "h1")], "h1")


def test_repo_codeowners_protects_what_grades_the_work():
    rules = pp.parse_codeowners((ROOT / ".github" / "CODEOWNERS").read_text())
    for path in [
        "scripts/measure_latency.py",
        "tests/platform/test_scripts.py",
        "sdk/tests/conftest.py",
        "sdk/pyproject.toml",
        "sdk/uv.lock",
        "sdk/scripts/release_artifacts.py",
        "packaging/binary/guardtrellis.spec",
        "Formula/guardtrellis.rb",
        "bucket/guardtrellis.json",
        ".claude-plugin/marketplace.json",
        "arms/claude-code/plugin/hooks/hooks.json",
        ".github/workflows/protected-paths.yml",
    ]:
        assert pp.owning_rule(rules, path) is not None, path
