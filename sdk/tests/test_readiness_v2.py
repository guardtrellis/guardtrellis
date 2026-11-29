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
    # The only problem: the real-file corpus was not evaluated, so no evidence is written.
    assert len(problems) == 1 and problems[0].startswith("real-file corpus not evaluated")
    metrics = body["metrics"]
    assert set(metrics) >= REQUIRED_METRICS
    defaults = [case for case in corpus.secret_cases() if case.profile == "default"]
    assert metrics["secret_formats_caught_default"] == len(defaults)
    assert metrics["secret_formats_total"] > metrics["secret_formats_caught_default"]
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


def test_a_clean_run_writes_scorable_evidence_to_a_path_with_spaces(tmp_path, monkeypatch):
    metrics = {key: 1 for key in REQUIRED_METRICS} | {"real_file_blocking_per_100k_lines": 0.0}
    monkeypatch.setattr(
        run, "build", lambda **_: ({"metrics": metrics, "details": {"drift": False}}, [])
    )
    out = tmp_path / "gate evidence" / "detection.json"
    assert run.main(["--out", str(out), "--measured-on", "2026-11-29"]) == 0
    evidence = json.loads(out.read_text(encoding="utf-8"))
    assert evidence["measured_on"] == "2026-11-29"
    assert isinstance(evidence["commit"], str)
    assert evidence["metrics"] == metrics


def test_a_failed_run_removes_stale_evidence(tmp_path, monkeypatch):
    out = tmp_path / "detection.json"
    out.write_text("{}", encoding="utf-8")
    body = {"metrics": {}, "details": {"drift": False}}
    monkeypatch.setattr(run, "build", lambda **_: (body, ["format missed under its profile: x"]))
    assert run.main(["--out", str(out)]) == 1
    assert not out.exists()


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


# --- Review of #15, items 2 and 3: honest default metrics; no score from a failed run ----


def _caught_by_default_secret(case):
    from guardtrellis import Action, SecretScanner, Stage

    check = SecretScanner().scan(case.text, stage=Stage.INPUT)
    return check.action != Action.ALLOW and run._covers(
        check.findings, case.text, case.secret, run.SECRET_CLASSES
    )


def test_default_metrics_count_default_profile_detection_only(built):
    from guardtrellis import PIIScanner, Stage

    metrics = built[0]["metrics"]
    secret_cases = corpus.secret_cases()
    default_secrets = sum(_caught_by_default_secret(case) for case in secret_cases)
    assert metrics["secret_formats_caught_default"] == default_secrets
    assert metrics["secret_formats_total"] == len(secret_cases)
    opt_in = [case for case in secret_cases if case.profile != "default"]
    assert metrics["secret_formats_opt_in_total"] == len(opt_in)
    assert metrics["secret_formats_caught_opt_in"] == len(opt_in)
    pii = corpus.pii_cases()
    default_pii = sum(
        run._covers(
            PIIScanner().scan(case.text, stage=Stage.INPUT).findings,
            case.text,
            case.secret,
            frozenset({"pii"}),
        )
        for case in pii
    )
    assert metrics["pii_cases_caught_default"] == default_pii < len(pii)
    assert metrics["pii_cases_opt_in_total"] == metrics["pii_cases_caught_opt_in"] == 3


def _run(tmp_path, *extra):
    out = tmp_path / "evidence" / "detection.json"
    report = tmp_path / "report.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "evaluation" / "readiness_v2" / "run.py"),
            "--out",
            str(out),
            "--report",
            str(report),
            *extra,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=600,
    )
    return completed, out, report


def test_a_run_without_real_files_writes_no_scorable_evidence(tmp_path):
    completed, out, report = _run(tmp_path, "--no-real-files")
    assert completed.returncode == 3, completed.stderr
    assert not out.exists()
    details = json.loads(report.read_text(encoding="utf-8"))
    assert "real-file corpus not evaluated" in " ".join(details["problems"])


def test_a_run_on_a_drifted_corpus_writes_no_scorable_evidence(tmp_path, monkeypatch):
    manifest = json.loads(run.MANIFEST.read_text(encoding="utf-8"))
    first = next(iter(manifest["held_out"]))
    manifest["held_out"][first]["sha256"] = "0" * 64
    drifted = tmp_path / "manifest.json"
    drifted.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(run, "MANIFEST", drifted)
    out = tmp_path / "detection.json"
    assert run.main(["--out", str(out)]) == 2
    assert not out.exists()
