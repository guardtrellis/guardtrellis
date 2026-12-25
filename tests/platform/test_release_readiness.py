"""An unpublished release rehearsal cannot confer release or signing credit."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / "scripts" / "release"
SHA = "ab" * 20
VERSION = (ROOT / "VERSION").read_text().strip()
SPEC = importlib.util.spec_from_file_location("gt_preview", RELEASE / "readiness.py")
preview = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preview)


@pytest.fixture(scope="module")
def manifest_text(tmp_path_factory):
    out = tmp_path_factory.mktemp("rehearsal") / "out"
    # Exercise the actual release plan, including routes with unbuilt artifacts.
    skip = [arg for name in ("pypi", "binary", "vsix", "arms") for arg in ("--skip", name)]
    subprocess.run(
        [sys.executable, str(RELEASE / "dry_run.py"), "--out", str(out), *skip],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=90,
    )
    return (out / "release-manifest.json").read_text(encoding="utf-8")


@pytest.fixture
def sources(manifest_text):
    manifest = json.loads(manifest_text)
    manifest["commit"] = SHA
    policy = preview.ev.load_thresholds()["property_tests"]
    targets = preview.robustness
    rows = [
        {
            "test": f"{file}::{func}",
            "host": host,
            "outcome": "passed",
            "seed": policy["seed"],
            "example_database": False,
            "valid_examples": policy["min_examples"],
            "max_examples": policy["min_examples"],
        }
        for file, func, host in targets.hypothesis_rows(targets.FUZZ_FILE, targets.FUZZ_TARGETS)
    ]
    counts = dict(total=1, passed=1, error=0, failed=0, skipped=0, xfailed=0, xpassed=0)
    fuzz = {
        "fuzz_targets": {"ok": True, "counts": counts},
        "hostile_content": {"ok": True, "counts": counts.copy()},
        "hypothesis": {"tests": rows},
    }
    report = {
        "commit": SHA,
        "measured_on": preview.ev.today().isoformat(),
        "metrics": {"fuzz_ok": True},
        "details": {"fuzz": fuzz},
    }
    return manifest, report


def scan(language, sha=SHA):
    return {
        "tool": {"name": "CodeQL"},
        "commit_sha": sha,
        "category": f"/language:{language}",
        "error": "",
    }


@pytest.fixture
def services(monkeypatch):
    repo = {"repo": {"full_name": preview.REPO}}
    pull = {"head": repo, "base": repo, "state": "open", "number": 23, "merge_commit_sha": SHA}
    project = {"info": {"name": "guardtrellis", "version": "0.1.0"}, "releases": {"0.1.0": [{}]}}
    replies = {
        "pulls": pull,
        "git": [],
        "pypi": project,
        "code-scanning": [
            scan("python"),
            scan("actions"),
            scan("javascript-typescript", "cd" * 20),
        ],
    }

    def fake(command, **kwargs):
        if command[0] == "gh":
            assert command[:6] == ("gh", "api", "--hostname", "github.com", "--method", "GET")
            assert command[-1].startswith(f"repos/{preview.REPO}/")
            key = command[-1].split("/")[3]
        else:
            assert command[0] == "curl" and command[-1] == "https://pypi.org/pypi/guardtrellis/json"
            key = "pypi"
        reply = replies[key]
        if reply is None:
            return subprocess.CompletedProcess(command, 1, b"", b"PRIVATE_MARKER")
        return subprocess.CompletedProcess(command, 0, json.dumps(reply).encode(), b"")

    monkeypatch.setattr(preview.ev, "checkout", lambda root: SHA)
    monkeypatch.setattr(preview.subprocess, "run", fake)
    return replies


def run(tmp_path, sources):
    manifest, robustness = tmp_path / "manifest.json", tmp_path / "robustness.json"
    manifest.write_text(json.dumps(sources[0]), encoding="utf-8")
    robustness.write_text(json.dumps(sources[1]), encoding="utf-8")
    return preview.main(
        [
            "--pr",
            "23",
            "--manifest",
            str(manifest),
            "--robustness",
            str(robustness),
            "--out-dir",
            str(tmp_path / "preview"),
        ]
    )


def test_preview_is_bound_to_the_revision_and_does_not_credit_stand_ins(
    tmp_path, sources, services
):
    assert run(tmp_path, sources) == 0
    output = tmp_path / "preview"
    security = json.loads((output / "release_security.json").read_text())
    channels = json.loads((output / "distribution.json").read_text())
    assert security["commit"] == channels["commit"] == SHA
    assert security["metrics"] == {
        "trusted_publishing": False,
        "attestations": False,
        "macos_signed": False,
        "windows_signed": False,
        "sbom": False,
        "code_scanning": False,
        "fuzzing": True,
    }
    assert channels["metrics"] == {"channels_published": 0, "channels_planned": 12}
    assert len(channels["details"]["planned"]) == 12
    assert run(tmp_path, sources) == 2  # never overwrite previous evidence


def test_scanning_requires_all_languages_on_this_commit(tmp_path, sources, services):
    services["code-scanning"].append(scan("javascript-typescript"))
    assert run(tmp_path, sources) == 0
    data = json.loads((tmp_path / "preview" / "release_security.json").read_text())
    assert data["metrics"]["code_scanning"] is True


@pytest.mark.parametrize(
    "problem",
    [
        "changed PR",
        "tag",
        "published",
        "PyPI",
        "wrong version",
        "other commit",
        "missing package",
        "duplicate",
        "signed build",
        "channel",
        "moved HEAD",
        "other fuzz report",
        "stale",
        "future",
        "missing target",
        "duplicate target",
        "wrong seed",
        "short",
        "skipped",
        "API error",
        "incomplete API",
        "scan error",
    ],
)
def test_ambiguous_or_unavailable_inputs_write_neither_file(
    problem, tmp_path, sources, services, monkeypatch, capsys
):
    manifest, report = sources
    artifacts = manifest["artifacts"]
    rows = report["details"]["fuzz"]["hypothesis"]["tests"]
    other = "cd" * 20
    if problem == "changed PR":
        services["pulls"]["merge_commit_sha"] = other
    elif problem == "tag":
        services["git"].append({"ref": f"refs/tags/v{VERSION}"})
    elif problem == "published":
        manifest["published"] = True
    elif problem == "PyPI":
        services["pypi"]["releases"][VERSION] = []
    elif problem == "wrong version":
        manifest["version"] = "0.0.1"
    elif problem == "other commit":
        manifest["commit"] = other
    elif problem == "missing package":
        next(a for a in artifacts if a["kind"] == "sbom")["artifact"] = "other"
    elif problem == "duplicate":
        artifacts.append(artifacts[0])
    elif problem == "signed build":
        next(a for a in artifacts if a["kind"] == "trusted-root")["stand_in"] = False
    elif problem == "channel":
        for a in artifacts:
            a["stores"] = [x for x in a["stores"] if x != "open-vsx"]
    elif problem == "moved HEAD":
        heads = iter([SHA, other])
        monkeypatch.setattr(preview.ev, "checkout", lambda root: next(heads))
    elif problem == "other fuzz report":
        report["commit"] = other
    elif problem in ("stale", "future"):
        days = (
            1
            if problem == "future"
            else -1 - preview.ev.load_thresholds()["evidence"]["max_age_days"]
        )
        report["measured_on"] = (preview.ev.today() + dt.timedelta(days=days)).isoformat()
    elif problem == "missing target":
        rows.pop()
    elif problem == "duplicate target":
        rows[0] = rows[1]
    elif problem == "wrong seed":
        rows[0]["seed"] += 1
    elif problem == "short":
        rows[0]["valid_examples"] -= 1
    elif problem == "skipped":
        report["details"]["fuzz"]["fuzz_targets"]["counts"]["skipped"] = 1
    elif problem == "API error":
        services["pypi"] = None
    elif problem == "incomplete API":
        services["code-scanning"] = [scan("python")] * 100
    elif problem == "scan error":
        services["code-scanning"][0]["error"] = "PRIVATE_MARKER"
    else:
        pytest.fail(problem)
    assert run(tmp_path, sources) == 2
    assert not (tmp_path / "preview").exists()
    assert "PRIVATE_MARKER" not in str(capsys.readouterr())
