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
    # Since the detection boost the default reads every format: the default-profile ones,
    # and the opt-in families' in their precise form.
    assert metrics["secret_formats_caught_default"] == len(corpus.secret_cases())
    assert metrics["secret_formats_total"] == metrics["secret_formats_caught_default"]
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
    monkeypatch.setattr(run, "_commit", lambda: ("0" * 40, False))
    out = tmp_path / "gate evidence" / "detection.json"
    assert run.main(["--out", str(out), "--measured-on", "2026-11-29"]) == 0
    evidence = json.loads(out.read_text(encoding="utf-8"))
    assert evidence["measured_on"] == "2026-11-29"
    assert evidence["commit"] == "0" * 40
    assert evidence["metrics"] == metrics


def test_a_dirty_work_tree_writes_no_evidence(tmp_path, monkeypatch):
    # Evidence names the checked-out HEAD; from a tree that differs from it, nothing is written.
    metrics = {key: 1 for key in REQUIRED_METRICS} | {"real_file_blocking_per_100k_lines": 0.0}
    monkeypatch.setattr(
        run, "build", lambda **_: ({"metrics": metrics, "details": {"drift": False}}, [])
    )
    monkeypatch.setattr(run, "_commit", lambda: ("0" * 40, True))
    monkeypatch.setenv("GITHUB_SHA", "f" * 40)
    out = tmp_path / "detection.json"
    out.write_text("{}", encoding="utf-8")
    assert run.main(["--out", str(out)]) == 4
    assert not out.exists()


def test_the_commit_is_the_checked_out_head_not_github_sha(monkeypatch):
    monkeypatch.setenv("GITHUB_SHA", "f" * 40)
    head, _dirty = run._commit()
    assert head != "f" * 40


def test_a_failed_run_removes_stale_evidence(tmp_path, monkeypatch):
    out = tmp_path / "detection.json"
    out.write_text("{}", encoding="utf-8")
    body = {"metrics": {}, "details": {"drift": False}}
    monkeypatch.setattr(run, "build", lambda **_: (body, ["format missed under its profile: x"]))
    assert run.main(["--out", str(out)]) == 1
    assert not out.exists()


# --- The pinned real-file corpus (review of #15, item 5) ---------------------------------


def _manifest():
    return json.loads(run.MANIFEST.read_text(encoding="utf-8"))


def test_the_corpus_is_pinned_to_pypi_artifacts_not_to_the_lock():
    manifest = _manifest()
    assert not set(manifest["tuned"]) & set(manifest["held_out"])
    totals = {"python": 0, "non_python": 0}
    for group in ("tuned", "held_out"):
        for name, entry in manifest[group].items():
            assert entry["url"].startswith("https://files.pythonhosted.org/"), name
            assert entry["url"].endswith("/" + entry["filename"]), name
            assert len(entry["sha256"]) == 64 and int(entry["sha256"], 16) >= 0, name
            for kind, count in entry["lines"].items():
                totals[kind] += count
    assert totals["python"] > 2_500_000 and totals["non_python"] > 400_000
    # Nothing is read from the installed environment, so a lock change cannot move it.
    import ast

    tree = ast.parse((ROOT / "evaluation" / "readiness_v2" / "run.py").read_text("utf-8"))
    modules = {
        node.module if isinstance(node, ast.ImportFrom) else alias.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert not any(module and module.startswith("importlib") for module in modules)


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("pkg/module.py", "python"),
        ("pkg/stubs.pyi", "python"),
        ("README.md", "non_python"),
        ("docs/index.rst", "non_python"),
        (".github/workflows/ci.yml", "non_python"),
        ("tests/cassettes/recorded.json", "non_python"),
        ("pyproject.toml", "non_python"),
        ("uv.lock", "non_python"),
        ("js/package-lock.json", "non_python"),
        ("scripts/release.sh", "non_python"),
        ("Makefile", "non_python"),
        (".env.example", "non_python"),
        ("pkg/_speedups.c", None),
        ("pkg/logo.png", None),
    ],
)
def test_files_fall_into_the_python_and_non_python_slices(path, kind):
    assert run.slice_of(path) == kind


def test_triage_entries_are_well_formed():
    triage = json.loads(run.TRIAGE.read_text(encoding="utf-8"))["findings"]
    assert triage
    for item in triage:
        assert item["verdict"] in ("true_positive", "false_positive")
        assert item["note"] and item["code"] and item["line"] > 0
        assert set(item["configs"]) <= {"default", "all_families"}


def _fake_sdist(tmp_path, files):
    import io
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"fake-1.0/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_real_file_evaluation_reports_slices_configs_and_the_controls_off_rate(
    tmp_path, monkeypatch
):
    import hashlib

    aws_example = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    files = {
        "pkg/marker.py": 'START = b"-----BEGIN OPENSSH PRIVATE KEY-----\\n"\n' * 3,
        "docs/setup.md": f"Set `aws_access_key_id = {aws_example}`.\n" + "prose\n" * 50,
        "config/db.yml": "url: postgres://user:pass@localhost/app\n",
        "pkg/notes.c": "/* ignored */\n",
        # A lower-case name in code: the opt-in assignment family reads it, the default's
        # environment-style rule (upper-case names) does not.
        "pkg/client.py": 'api_key = "' + "Kq7vR2mXw9LpT4sZ" + '"\nNAME = "a' + chr(0x200B) + 'b"\n',
    }
    data = _fake_sdist(tmp_path, files)
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "fake-1.0.tar.gz").write_bytes(data)
    entry = {
        "version": "1.0",
        "filename": "fake-1.0.tar.gz",
        "url": "https://files.pythonhosted.org/fake-1.0.tar.gz",
        "sha256": hashlib.sha256(data).hexdigest(),
        "lines": {"non_python": 52, "python": 5},
    }
    triage = tmp_path / "triage.json"
    triage.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "distribution": "fake",
                        "path": "config/db.yml",
                        "line": 1,
                        "code": "secret_postgresql_uri",
                        "verdict": "false_positive",
                        "configs": ["all_families"],
                        "note": "placeholder",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(run.CACHE_ENV, str(cache))
    monkeypatch.setattr(run, "TRIAGE", triage)
    result = run.evaluate_real_files({"tuned": {"fake": entry}, "held_out": {}})
    assert result["drift"] == []
    assert result["lines_by_group_and_slice"] == {"tuned/non_python": 52, "tuned/python": 5}
    groups = result["groups"]
    # Controls on: the marker and the documented example pass; the URI needs the opt-in.
    assert groups["default/tuned/python"]["blocking"] == 0
    assert groups["default/tuned/non_python"]["blocking"] == 0
    assert groups["all_families/tuned/non_python"]["by_code"] == {"secret_postgresql_uri": 1}
    assert groups["all_families/tuned/non_python"]["false_positives"] == 1
    # Controls off: both come back, so the corpus shows what the controls remove.
    assert groups["controls_off/tuned/python"]["by_code"] == {"secret_private_key": 3}
    assert groups["controls_off/tuned/non_python"]["by_code"] == {"secret_aws_access_key_id": 1}
    assert result["per_100k_lines"] == 0.0
    assert result["controls_off_per_100k_lines"] > result["per_100k_lines"]
    # Non-blocking findings are counted next to the blocking ones: the invisible character
    # by default, and the opt-in credential assignment only with every opt-in on.
    assert groups["default/tuned/python"]["non_blocking_by_code"] == {"invisible_control": 1}
    assert groups["all_families/tuned/python"]["non_blocking_by_code"] == {
        "invisible_control": 1,
        "secret_credential_assignment": 1,
    }
    assert "non_blocking" not in groups["controls_off/tuned/python"]
    assert result["non_blocking"]["default"]["by_class"] == {"invisible": 1}
    assert result["non_blocking"]["all_families"]["by_class"] == {
        "invisible": 1,
        "secret_weak": 1,
    }
    assert result["all_families_non_blocking_per_100k_lines"] == round(2 / 57 * 100_000, 3)
    # A changed artifact is drift, found before any scan.
    (cache / "fake-1.0.tar.gz").write_bytes(data + b"x")
    assert (
        result["drift"] == []
        and run.evaluate_real_files({"tuned": {"fake": entry}, "held_out": {}})["drift"]
    )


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
    # Every case, the Indian formats next to their own word (the detection boost).
    assert metrics["pii_cases_caught_default"] == default_pii == len(pii)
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
    first = next(iter(manifest["tuned"].values()))
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / first["filename"]).write_bytes(b"not the pinned artifact")  # no network needed
    monkeypatch.setenv(run.CACHE_ENV, str(cache))
    out = tmp_path / "detection.json"
    assert run.main(["--out", str(out)]) == 2
    assert not out.exists()


# --- Re-review of #15: non-blocking findings on the real-file corpus, under ceilings ------


def _non_blocking(findings, **by_class):
    return {"findings": findings, "by_class": by_class}


def test_a_non_blocking_count_over_its_ceiling_is_a_problem():
    ceilings = {
        "non_blocking": {
            "default": _non_blocking(10, pii=8, invisible=2),
            "all_families": _non_blocking(20, pii=8, invisible=2, secret_weak=10),
        }
    }
    within = {
        "default": _non_blocking(10, pii=8, invisible=2),
        "all_families": _non_blocking(20, pii=8, invisible=2, secret_weak=10),
    }
    assert run.ceiling_problems(within, ceilings) == []
    regressed = dict(within, all_families=_non_blocking(21, pii=8, invisible=2, secret_weak=11))
    assert run.ceiling_problems(regressed, ceilings) == [
        "non-blocking findings over the ceiling in ceilings_v2.json: all_families findings 21 > 20",
        "non-blocking findings over the ceiling in ceilings_v2.json: "
        "all_families secret_weak 11 > 10",
    ]
    # A class with no recorded ceiling has a ceiling of zero.
    new_class = dict(within, default=_non_blocking(10, pii=7, invisible=2, coverage_partial=1))
    assert run.ceiling_problems(new_class, ceilings) == [
        "non-blocking findings over the ceiling in ceilings_v2.json: default coverage_partial 1 > 0"
    ]


def test_the_recorded_ceilings_cover_the_measured_configurations():
    ceilings = json.loads(run.CEILINGS.read_text(encoding="utf-8"))["non_blocking"]
    measured = {name for name, _, controls, _ in run.CONFIGS if controls}
    assert set(ceilings) == measured
    for limits in ceilings.values():
        assert set(limits["by_class"]) <= run.NON_BLOCKING
        assert sum(limits["by_class"].values()) >= limits["findings"]


def _pinned_corpus_available() -> bool:
    import os

    if os.environ.get("GT_READINESS_FETCH") == "1":
        return True
    manifest = json.loads(run.MANIFEST.read_text(encoding="utf-8"))
    cache = run._cache_dir()
    entries = [*manifest["tuned"].values(), *manifest["held_out"].values()]
    return all((cache / entry["filename"]).exists() for entry in entries)


@pytest.mark.skipif(
    not _pinned_corpus_available(),
    reason="needs the pinned real-file corpus in GT_READINESS_CACHE (or GT_READINESS_FETCH=1); "
    "run.py enforces the same ceilings",
)
def test_non_blocking_findings_on_the_pinned_corpus_stay_under_their_ceilings():
    # The opt-in credential detector once went from 382 to 599 findings here unnoticed:
    # a placeholder regression shows up as non-blocking findings, not blocking ones.
    real = run.evaluate_real_files(json.loads(run.MANIFEST.read_text(encoding="utf-8")))
    assert real["drift"] == []
    ceilings = json.loads(run.CEILINGS.read_text(encoding="utf-8"))
    assert run.ceiling_problems(real["non_blocking"], ceilings) == [], real["non_blocking"]
