"""Combine synthetic install reports without hiding errors or crediting a missing OS."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "evidence"))
import install_matrix as matrix  # noqa: E402

SHA = "b2" * 20
VERSION = matrix.check_version.app_version(ROOT)  # what an app built here reports
TARGETS = {"linux": "linux-x64", "macos": "darwin-arm64", "windows": "windows-x64"}


@pytest.fixture(autouse=True)
def checkout(monkeypatch):
    monkeypatch.setattr(matrix.ev, "checkout", lambda root: SHA)


def native(system: str, seconds=2):
    key, flags = (
        ("install_ps1", "-Offline -SkipAttestation")
        if system == "windows"
        else ("install_sh", "--offline --skip-attestation")
    )
    return {
        "commit": SHA,
        "measured_on": matrix.ev.today().isoformat(),
        "metrics": {"install_to_block_seconds": {system: seconds}, "no_python_required": True},
        "details": {
            "target": TARGETS[system],
            "version": VERSION,
            "archive_sha256": "ab" * 32,
            "not_measured": sorted(set(TARGETS) - {system}),
            "run": {
                "blocked": True,
                "benign_before_and_after": True,
                "host": "claude-code",
                "seconds": seconds,
                "python_probe": "Python and uv absent before and after",
                key: f"pinned SHA256SUMS, {flags}",
            },
            "product_failures": [],
        },
    }


def run(tmp_path, *reports):
    paths = []
    for i, report in enumerate(reports):
        path = tmp_path / f"native-{i}.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        paths.append(str(path))
    out = tmp_path / "combined.json"
    code = matrix.main(["--out", str(out), *paths])
    return code, json.loads(out.read_text()) if out.is_file() else None


def test_distinct_os_reports_retain_dates_hashes_and_times(tmp_path):
    mac = native("macos", 4.5)
    mac["measured_on"] = (matrix.ev.today() - dt.timedelta(days=2)).isoformat()
    code, report = run(tmp_path, mac, native("windows", 10), native("linux"))
    assert code == 0
    assert report["commit"] == SHA and report["measured_on"] == mac["measured_on"]
    assert report["metrics"]["install_to_block_seconds"] == {
        "macos": 4.5,
        "windows": 10,
        "linux": 2,
    }
    assert report["metrics"]["no_python_required"] is True
    assert report["details"]["not_measured"] == []
    digest = hashlib.sha256((tmp_path / "native-0.json").read_bytes()).hexdigest()
    assert report["details"]["native"]["macos"]["report_sha256"] == digest
    assert report["details"]["native"]["windows"]["archive_sha256"] == "ab" * 32


def test_absent_system_is_never_inferred_from_a_different_runner(tmp_path):
    code, report = run(tmp_path, native("macos"), native("linux"))
    assert code == 0
    assert report["details"]["not_measured"] == ["windows"]
    assert "windows" not in report["metrics"]["install_to_block_seconds"]


def test_two_architectures_on_one_os_are_still_two_attempts(tmp_path):
    second = native("linux", 1)
    second["details"]["target"] = "linux-arm64"
    assert run(tmp_path, native("linux"), second) == (2, None)


def test_failed_install_retains_the_gate_failure_without_copying_process_output(tmp_path):
    data = native("windows")
    data["metrics"] = {"no_python_required": False, "install_to_block_seconds": {}}
    data["details"].update(product_failures=["PRIVATE_MARKER"], run={}, archive_sha256=None)
    code, report = run(tmp_path, native("linux"), data)
    assert code == 1
    assert report["metrics"] == {
        "no_python_required": False,
        "install_to_block_seconds": {"linux": 2},
    }
    assert report["details"]["product_failures"] and "PRIVATE_MARKER" not in json.dumps(report)
    assert report["details"]["not_measured"] == ["macos"]


@pytest.mark.parametrize("seconds", [False, True, 0, -1, "2", float("nan"), float("inf"), 300, 320])
def test_invalid_or_late_success_is_not_evidence(tmp_path, seconds):
    assert run(tmp_path, native("macos", seconds)) == (2, None)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("blocked", False),
        ("benign_before_and_after", False),
        ("benign_before_and_after", 1),
        ("host", "other"),
        ("python_probe", "inconclusive"),
        ("install_sh", "another installer"),
        ("seconds", 3),
    ],
)
def test_controls_and_timer_must_match(tmp_path, key, value):
    data = native("linux")
    data["details"]["run"][key] = value
    assert run(tmp_path, data) == (2, None)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("product_failures", ["failed"]),
        ("archive_sha256", "missing"),
        ("version", "old"),
        ("not_measured", []),
        ("target", "other"),
        ("target", "windows-x64"),
    ],
)
def test_inconsistent_native_details_do_not_count(tmp_path, key, value):
    data = native("linux")
    data["details"][key] = value
    assert run(tmp_path, data) == (2, None)


@pytest.mark.parametrize("days", [-31, 1])
def test_old_or_future_run_cannot_be_freshened(tmp_path, days):
    data = native("windows")
    data["measured_on"] = (matrix.ev.today() + dt.timedelta(days=days)).isoformat()
    assert run(tmp_path, data, native("macos")) == (2, None)


def test_old_single_prompt_probe_is_refused(tmp_path):
    data = native("macos")
    del data["details"]["run"]["benign_before_and_after"]
    assert run(tmp_path, data) == (2, None)


def test_other_commit_writes_nothing(tmp_path):
    another = native("macos")
    another["commit"] = "10" * 20
    assert run(tmp_path, native("linux"), another) == (2, None)


def test_checkout_must_stay_on_the_same_commit(tmp_path, monkeypatch):
    commits = iter([SHA, "10" * 20])
    monkeypatch.setattr(matrix.ev, "checkout", lambda root: next(commits))
    assert run(tmp_path, native("linux")) == (2, None)


def test_existing_output_is_preserved(tmp_path):
    (tmp_path / "combined.json").write_text('{"original":true}')
    assert run(tmp_path, native("linux")) == (2, {"original": True})
