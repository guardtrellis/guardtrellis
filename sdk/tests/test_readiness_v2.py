"""The readiness v2 evaluation: evidence shape, expectations, privacy and the pinned corpus."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.readiness_v2 import corpus, run

ROOT = Path(__file__).resolve().parents[1]
SCORE_SCRIPT = ROOT.parent / "scripts" / "readiness_score.py"
REQUIRED_METRICS = {
    "secret_formats_caught_default",
    "secret_formats_total",
    "disguises_caught_default",
    "disguises_total",
    "pii_cases_caught_default",
    "pii_cases_total",
    "benign_false_positives",
}


@pytest.fixture(scope="module")
def built():
    return run.build(real_files=False, limit=1.0)


def test_every_expectation_holds_without_the_real_file_corpus(built):
    body, problems = built
    assert problems == []
    metrics = body["metrics"]
    assert set(metrics) == REQUIRED_METRICS
    assert metrics["secret_formats_caught_default"] == metrics["secret_formats_total"] > 30
    assert metrics["pii_cases_caught_default"] == metrics["pii_cases_total"]
    assert metrics["benign_false_positives"] == 0
    misses = len(corpus.known_miss_cases()) + len(corpus.pii_known_miss_cases())
    assert metrics["disguises_total"] - metrics["disguises_caught_default"] == misses


def test_known_misses_page_lists_exactly_the_known_miss_cases():
    listed = run.known_miss_ids()
    cases = {c.id for c in (*corpus.known_miss_cases(), *corpus.pii_known_miss_cases())}
    assert listed == cases


def test_disguises_are_only_shapes_the_legacy_profile_missed():
    from guardtrellis import Action, SecretScanner, Stage

    legacy = SecretScanner(profile="legacy-0.2")
    caught = [
        c.id
        for c in corpus.evasion_cases()
        if legacy.scan(c.text, stage=Stage.INPUT).action == Action.BLOCK
    ]
    assert caught == []


def test_evidence_never_carries_a_generated_value(built):
    body, _ = built
    payload = json.dumps(body)
    values = [
        case.secret
        for group in (
            corpus.secret_cases(),
            corpus.evasion_cases(),
            corpus.known_miss_cases(),
            corpus.pii_cases(),
            corpus.pii_evasion_cases(),
            corpus.pii_known_miss_cases(),
        )
        for case in group
    ]
    assert all(len(value) >= 8 for value in values)
    leaked = [value[:12] for value in values if value in payload]
    assert leaked == []


@pytest.mark.skipif(not SCORE_SCRIPT.exists(), reason="needs the platform checkout")
def test_evidence_scores_with_the_platform_formula(built):
    spec = importlib.util.spec_from_file_location("readiness_score", SCORE_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    metrics = dict(built[0]["metrics"], real_file_blocking_per_100k_lines=0.0)
    score = module.score_detection(metrics, {"detection": {"max_blocking_per_100k_lines": 1.0}})
    assert 7.0 <= score <= 10.0


def test_cli_writes_fresh_evidence_to_a_path_with_spaces(tmp_path):
    destination = tmp_path / "gate evidence" / "detection.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "evaluation" / "readiness_v2" / "run.py"),
            "--no-real-files",
            "--measured-on",
            "2026-11-29",
            "--out",
            str(destination),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert completed.returncode == 0, completed.stderr
    evidence = json.loads(destination.read_text(encoding="utf-8"))
    assert evidence["measured_on"] == "2026-11-29"
    assert isinstance(evidence["commit"], str)
    assert set(evidence["metrics"]) == REQUIRED_METRICS
    assert json.loads(completed.stdout) == evidence["metrics"]


# --- The pinned real-file corpus ----------------------------------------------------------


def _manifest():
    return json.loads(run.MANIFEST.read_text(encoding="utf-8"))


def _drift():
    manifest = _manifest()
    drifted = []
    for group in ("tuned", "held_out"):
        for name, pinned in manifest[group].items():
            try:
                if run.fingerprint(name) != pinned:
                    drifted.append(name)
            except run.PackageNotFoundError:
                drifted.append(name)
    return drifted


def test_manifest_and_triage_are_well_formed():
    manifest = _manifest()
    assert not set(manifest["tuned"]) & set(manifest["held_out"])
    lines = sum(v["lines"] for group in ("tuned", "held_out") for v in manifest[group].values())
    assert lines > 1_000_000
    triage = json.loads(run.TRIAGE.read_text(encoding="utf-8"))["findings"]
    for item in triage:
        assert item["verdict"] in ("true_positive", "false_positive")
        assert item["note"] and item["code"] and item["line"] > 0


@pytest.mark.parametrize(
    ("distribution", "path"),
    [
        ("pydantic", "pydantic/networks.py"),
        ("google-auth", "google/auth/crypt/_python_rsa.py"),
        ("google-auth", "google/auth/transport/_mtls_helper.py"),
        ("google-auth", "google/oauth2/gdch_credentials.py"),
        ("cryptography", "cryptography/hazmat/primitives/serialization/ssh.py"),
        ("google-genai", "google/genai/tests/gaos/test_triggers_lifecycle.py"),
    ],
)
def test_files_behind_the_triage_match_it(distribution, path):
    drifted = _drift()
    if drifted:
        pytest.skip(f"installed packages differ from the pin: {drifted[:5]}")
    text = dict(run._files(distribution))[path]
    assert text is not None
    triaged = {
        (item["line"], item["code"])
        for item in json.loads(run.TRIAGE.read_text(encoding="utf-8"))["findings"]
        if (item["distribution"], item["path"]) == (distribution, path)
    }
    assert run.scan_real_file(text, run._scanners(all_families=False)) == []
    assert set(run.scan_real_file(text, run._scanners(all_families=True))) == triaged
