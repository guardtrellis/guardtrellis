"""CI runs what docs/runbook.md ("CI and its cost") says, and runs every guard.

CI itself cannot run until the branches are pushed, so this checks the workflow files: the
matrix the sdk workflow picks for each event (by running its own `pick` script), the branch
filters, the required job names, and that the `scripts` job wires in every guard. The
workflows are linted by actionlint in test_workflows.py.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from conftest import ROOT, skip_or_fail

WORKFLOWS = ROOT / ".github" / "workflows"
TRUNK = "feat/platform"
LINUX_312 = [{"os": "ubuntu-latest", "python": "3.12"}]
LINUX_ALL = [{"os": "ubuntu-latest", "python": v} for v in ("3.11", "3.12", "3.13", "3.14")]
FULL = LINUX_ALL + [{"os": "macos-26", "python": "3.12"}, {"os": "windows-2025", "python": "3.12"}]


def load(name: str) -> dict:
    try:
        import yaml
    except ImportError:
        skip_or_fail("PyYAML is not installed; run from the SDK's environment (uv run)")
    data = yaml.safe_load((WORKFLOWS / name).read_text())
    # YAML 1.1 reads the key `on` as true.
    data["on"] = data.pop(True, data.get("on"))
    return data


@pytest.fixture(scope="module")
def sdk() -> dict:
    return load("sdk.yml")


@pytest.fixture(scope="module")
def platform() -> dict:
    return load("platform.yml")


def pick(sdk: dict, tmp_path: Path, event: str, commit_age_hours: int = 1) -> dict[str, str]:
    """Run the plan job's `pick` step for an event in a repo whose tip is that old."""
    step = next(s for s in sdk["jobs"]["plan"]["steps"] if s.get("id") == "pick")
    repo = tmp_path / "repo"
    repo.mkdir()
    date = f"{int(time.time()) - commit_age_hours * 3600} +0000"
    env = {
        **os.environ,
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_DATE": date,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "tip"],
        cwd=repo,
        env=env,
        check=True,
    )
    output = tmp_path / "github_output"
    output.write_text("")
    subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=repo,
        env={**os.environ, "EVENT": event, "GITHUB_OUTPUT": str(output)},
        check=True,
    )
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True)
    values["head"] = head.stdout.strip()
    return values


# --- the schedule -------------------------------------------------------------------------


def test_a_pull_request_runs_linux_312_only(sdk, tmp_path):
    out = pick(sdk, tmp_path, "pull_request")
    assert json.loads(out["matrix"])["include"] == LINUX_312
    assert out["skip"] == "false" and out["ref"] == ""


def test_a_push_to_the_trunk_runs_linux_311_to_314(sdk, tmp_path):
    out = pick(sdk, tmp_path, "push")
    assert json.loads(out["matrix"])["include"] == LINUX_ALL
    assert out["skip"] == "false" and out["ref"] == ""


def test_the_nightly_runs_the_full_matrix_on_a_recent_trunk(sdk, tmp_path):
    out = pick(sdk, tmp_path, "schedule", commit_age_hours=29)
    assert json.loads(out["matrix"])["include"] == FULL
    assert out["skip"] == "false"
    assert out["ref"] == out["head"], "every cell must test the commit the plan job saw"


def test_the_nightly_skips_a_trunk_unchanged_for_30_hours(sdk, tmp_path):
    out = pick(sdk, tmp_path, "schedule", commit_age_hours=31)
    assert out["skip"] == "true"


def test_a_manual_run_gets_the_full_matrix(sdk, tmp_path):
    out = pick(sdk, tmp_path, "workflow_dispatch")
    assert json.loads(out["matrix"])["include"] == FULL
    assert out["skip"] == "false" and out["ref"] == ""


def test_the_nightly_checks_out_the_trunk(sdk):
    assert sdk["env"]["TRUNK"] == TRUNK
    plan_checkout = sdk["jobs"]["plan"]["steps"][0]
    assert plan_checkout["uses"].startswith("actions/checkout@")
    assert (
        plan_checkout["with"]["ref"] == "${{ github.event_name == 'schedule' && env.TRUNK || '' }}"
    )
    test_checkout = sdk["jobs"]["test"]["steps"][0]
    assert test_checkout["with"]["ref"] == "${{ needs.plan.outputs.ref }}"
    assert sdk["jobs"]["test"]["if"] == "needs.plan.outputs.skip != 'true'"


def test_the_triggers_match_the_runbook(sdk, platform):
    assert sdk["on"]["push"] == {"branches": [TRUNK, "main"]}
    assert platform["on"]["push"] == {"branches": [TRUNK, "main"]}
    assert sdk["on"]["pull_request"] is None and platform["on"]["pull_request"] is None
    assert "workflow_dispatch" in sdk["on"]
    assert [entry["cron"] for entry in sdk["on"]["schedule"]] == ["30 20 * * *"]


# --- required checks ------------------------------------------------------------------------


def test_required_check_names_are_stable(sdk, platform):
    # Branch protection matches these names exactly (docs/runbook.md).
    assert sdk["jobs"]["test"]["name"] == "test (${{ matrix.os }}, ${{ matrix.python }})"
    assert platform["jobs"]["scripts"]["name"] == "scripts"


def test_required_jobs_never_skip(platform):
    # A skipped job reports success under the same name.
    assert all("if" not in job for job in platform["jobs"].values())


def test_the_scripts_job_runs_every_guard(platform):
    job = platform["jobs"]["scripts"]
    commands = "\n".join(step.get("run", "") for step in job["steps"])
    for needed in (
        "python scripts/check_workflows.py",
        "tests/platform tests/structure",
        "lint-imports --no-cache",
        "python scripts/check_duplication.py",
        "python scripts/check_version.py",
        "scripts/check_test_counts.py --base HEAD^1",
    ):
        assert needed in commands, needed
    lint = next(s for s in job["steps"] if "lint-imports" in s.get("run", ""))
    assert lint["working-directory"] == "sdk"
    assert job["steps"][0]["with"]["fetch-depth"] == 2, "the count guard reads HEAD^1"
    assert job["env"]["GT_REQUIRE_SPEC"] == "1", "a guard test must not skip silently in CI"
    assert job["runs-on"] == "ubuntu-latest"
    setup = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/setup-python@"))
    assert setup["with"]["python-version"] == "3.12"


def test_both_workflows_install_the_same_uv(sdk, platform):
    def pins(workflow: dict) -> set[str]:
        runs = [s.get("run", "") for job in workflow["jobs"].values() for s in job["steps"]]
        return {r for r in runs if "pip install 'uv==" in r}

    assert pins(sdk) == pins(platform) and len(pins(sdk)) == 1
