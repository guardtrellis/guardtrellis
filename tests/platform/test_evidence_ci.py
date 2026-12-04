"""CI for the Wave 2 evidence: where each producer runs, what it uploads, and the Wave 2 gate
scoring only its own run's artifacts; and the CodeQL workflow (runbook, "Before the first
push", item 2). The workflows cannot run until the push, so this checks the files; they are
linted by actionlint in tests/structure/test_workflows.py."""

from __future__ import annotations

from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
NOT_A_PR = "github.event_name != 'pull_request'"


def load(name: str) -> dict[str, Any]:
    import yaml

    data = yaml.safe_load((WORKFLOWS / name).read_text())
    data["on"] = data.pop(True, data.get("on"))
    return data


def step(job: dict[str, Any], needle: str) -> dict[str, Any]:
    return next(
        s for s in job["steps"] if needle in str(s.get("run", "")) or needle in str(s.get("uses", ""))
    )


def test_the_e2e_workflow_is_called_by_sdk_for_the_trunk_nightly_and_manual_runs():
    e2e, sdk = load("e2e.yml"), load("sdk.yml")
    # Pull requests run the fast tier in e2e.yml itself; everything else comes through
    # sdk.yml, so the Wave 2 gate has the E2E evidence in its own run (and nothing runs twice).
    assert set(e2e["on"]) == {"pull_request", "workflow_dispatch", "workflow_call"}
    assert set(e2e["on"]["workflow_call"]["inputs"]) == {"ref", "tier"}
    call = sdk["jobs"]["e2e"]
    assert call["uses"] == "./.github/workflows/e2e.yml"
    assert call["with"] == {"ref": "${{ needs.plan.outputs.ref }}", "tier": "full"}
    assert call["needs"] == "plan" and NOT_A_PR in call["if"]
    for job in e2e["jobs"].values():
        checkout = job["steps"][0]
        assert checkout["uses"].startswith("actions/checkout@")
        assert checkout["with"]["ref"] == "${{ inputs.ref }}", "every job tests the commit sdk.yml chose"
    assert e2e["jobs"]["full"]["env"]["TIER"] == "${{ inputs.tier || 'full' }}"
    assert e2e["permissions"] == {"contents": "read"}


def test_the_e2e_evidence_job_writes_enforcement_and_docs_from_the_matrix_report():
    job = load("e2e.yml")["jobs"]["evidence"]
    assert job["needs"] == ["fast", "full"] and "!cancelled()" in job["if"]
    download = step(job, "actions/download-artifact@")
    assert download["with"]["pattern"] == "e2e-f*" and download["with"]["merge-multiple"] is True
    for dimension in ("enforcement", "docs"):
        run = step(job, f"scripts/evidence/{dimension}.py")["run"]
        assert '--e2e-report "$RUNNER_TEMP/e2e-report"' in run
        assert f'--out "$RUNNER_TEMP/evidence/{dimension}.json"' in run
        # A protocol breach (2, 3) fails the step and nothing is uploaded; a product failure
        # (1) is honest evidence and is uploaded.
        assert 'if [ "$status" -gt 1 ]; then exit "$status"; fi' in run and "|| true" not in run
        upload = next(s for s in job["steps"] if s.get("with", {}).get("name") == f"evidence-{dimension}")
        assert upload["with"]["path"] == f"${{{{ runner.temp }}}}/evidence/{dimension}.json"
        assert upload["with"]["if-no-files-found"] == "error"
        assert job["steps"].index(upload) == job["steps"].index(step(job, f"evidence/{dimension}.py")) + 1
    assert all("if" not in s and "continue-on-error" not in s for s in job["steps"])
    assert "permissions" not in job


def test_the_platform_job_scores_the_green_cells_markers():
    sdk = load("sdk.yml")
    job = sdk["jobs"]["evidence-platform"]
    assert job["needs"] == ["plan", "test"]
    assert "!cancelled()" in job["if"] and NOT_A_PR in job["if"]
    download = step(job, "actions/download-artifact@")
    assert download["with"]["pattern"] == "platform-cell-*"
    run = step(job, "platform_matrix.py --cells")["run"]
    assert '--out "$RUNNER_TEMP/evidence/platform.json"' in run
    assert 'if [ "$status" -gt 1 ]; then exit "$status"; fi' in run
    assert job["steps"][-1]["with"]["name"] == "evidence-platform"
    assert all("if" not in s and "continue-on-error" not in s for s in job["steps"])


def test_the_wave2_gate_scores_only_this_runs_evidence_of_one_commit():
    sdk = load("sdk.yml")
    gate = sdk["jobs"]["readiness-gate-wave2"]
    assert gate["name"] == "readiness gate (wave 2)"
    assert set(gate["needs"]) == {
        "plan",
        "evidence-detection",
        "evidence-code-quality",
        "evidence-robustness",
        "evidence-platform",
        "evidence-install",
        "e2e",
    }
    assert "!cancelled()" in gate["if"] and NOT_A_PR in gate["if"]
    download = step(gate, "actions/download-artifact@")
    assert download["with"] == {
        "pattern": "evidence-*",
        "merge-multiple": True,
        "path": "${{ runner.temp }}/run-evidence",
    }
    score = gate["steps"][-1]["run"]
    assert "python scripts/evidence/gate.py --wave 2" in score
    # Review 1, S1: no gate passes on a run whose E2E suite failed.
    assert gate["steps"][-1]["env"] == {"E2E_RESULT": "${{ needs.e2e.result }}"}
    assert 'if [ "$E2E_RESULT" != success ]; then' in score
    assert '--evidence-dir "$RUNNER_TEMP/run-evidence"' in score and 'exit "$status"' in score
    assert "gates/evidence" not in score and "|| true" not in score
    # Wave 1's gate goes through the same wrapper (gate evidence review 2, N1).
    assert "python scripts/evidence/gate.py --wave 1" in sdk["jobs"]["readiness-gate"]["steps"][-1]["run"]
    assert sdk["permissions"] == {"contents": "read"}
    assert all(
        "permissions" not in sdk["jobs"][j] for j in ("readiness-gate-wave2", "evidence-platform", "e2e")
    )


def test_codeql_scans_the_sdk_scripts_and_the_vscode_arm_with_least_privilege():
    codeql = load("codeql.yml")
    assert codeql["on"]["pull_request"] == {"branches": ["feat/platform", "main"]}
    assert codeql["on"]["push"] == {"branches": ["feat/platform", "main"]}
    (cron,) = (entry["cron"] for entry in codeql["on"]["schedule"])
    assert cron.split()[2:4] == ["*", "*"] and cron.split()[4] != "*", "weekly"
    assert codeql["permissions"] == {"contents": "read"}
    (job,) = codeql["jobs"].values()
    assert job["permissions"] == {"actions": "read", "contents": "read", "security-events": "write"}
    paths = {cell["language"]: cell["paths"] for cell in job["strategy"]["matrix"]["include"]}
    assert paths["python"] == '["sdk", "scripts"]'
    assert paths["javascript-typescript"] == '["arms/vscode"]'
    init = step(job, "github/codeql-action/init@")
    assert init["with"]["build-mode"] == "none"
    assert "paths: ${{ matrix.paths }}" in init["with"]["config"]
    analyze = step(job, "github/codeql-action/analyze@")
    assert analyze["with"]["category"] == "/language:${{ matrix.language }}"
    for s in job["steps"]:
        uses = s.get("uses", "")
        assert not uses or len(uses.split("@", 1)[1]) == 40, uses
    assert step(job, "actions/checkout@")["with"]["persist-credentials"] is False


def test_the_install_job_builds_the_frozen_binary_and_uploads_honest_evidence():
    sdk = load("sdk.yml")
    job = sdk["jobs"]["evidence-install"]
    assert job["needs"] == "plan" and NOT_A_PR in job["if"]
    run = step(job, "scripts/evidence/install.py")["run"]
    assert '--out "$RUNNER_TEMP/evidence/install.json"' in run
    assert 'if [ "$status" -gt 1 ]; then exit "$status"; fi' in run
    assert job["steps"][-1]["with"]["name"] == "evidence-install"
    assert all("if" not in s and "continue-on-error" not in s for s in job["steps"])


def test_the_host_clis_are_installed_from_a_lockfile():
    # Review 1, N7: pinned with their integrity, no install scripts, never npm install -g.
    import json

    text = (WORKFLOWS / "e2e.yml").read_text()
    assert "npm install" not in text
    e2e = load("e2e.yml")
    for name in ("full", "real-hosts"):
        install = step(e2e["jobs"][name], "npm ci")
        assert install["working-directory"] == "e2e/host-clis"
        assert "npm ci --ignore-scripts --no-audit --no-fund" in install["run"]
    folder = ROOT / "e2e" / "host-clis"
    wanted = json.loads((folder / "package.json").read_text())["dependencies"]
    assert all(version[0].isdigit() for version in wanted.values()), "exact versions"
    lock = json.loads((folder / "package-lock.json").read_text())["packages"]
    for name, version in wanted.items():
        entry = lock[f"node_modules/{name}"]
        assert entry["version"] == version and entry["integrity"].startswith("sha512-")
        assert not entry.get("hasInstallScript")
