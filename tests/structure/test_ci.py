"""CI runs what docs/runbook.md ("CI and its cost") says, and runs every guard.

CI itself cannot run until the branches are pushed, so this checks the workflow files and
the scripts they call: the matrix scripts/ci_plan.sh picks for each event (run for real),
that the sdk job's steps live in scripts/ci_full.sh (so the nightly, started from main's
copy of sdk.yml, runs the trunk's steps), the branch filters, the required job names, and
that the `scripts` job runs every guard exactly as written. Workflows are linted by
actionlint in test_workflows.py.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest
from gt_structure_helpers import ROOT, skip_or_fail

WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPTS = ROOT / "scripts"
TRUNK = "feat/platform"
PYTHONS = ("3.11", "3.12", "3.13", "3.14")
LINUX_312 = [{"os": "ubuntu-latest", "python": "3.12"}]
FULL = [
    {"os": os_label, "python": python}
    for os_label in ("ubuntu-latest", "macos-26", "windows-2025")
    for python in PYTHONS
]
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"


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


def plan(tmp_path: Path, event: str, commit_age_hours: int = 1) -> tuple[int, dict[str, str]]:
    """Run scripts/ci_plan.sh for an event in a repo whose tip is that old."""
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
    result = subprocess.run(
        ["bash", str(SCRIPTS / "ci_plan.sh")],
        cwd=repo,
        env={**os.environ, "EVENT": event, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
    )
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True)
    values["head"] = head.stdout.strip()
    return result.returncode, values


# --- the schedule -------------------------------------------------------------------------


def test_a_pull_request_runs_linux_312_only(tmp_path):
    code, out = plan(tmp_path, "pull_request")
    assert code == 0
    assert json.loads(out["matrix"])["include"] == LINUX_312
    assert out["skip"] == "false" and out["ref"] == ""


def test_a_push_to_the_trunk_runs_three_oses_and_four_pythons(tmp_path):
    code, out = plan(tmp_path, "push")
    assert code == 0
    assert json.loads(out["matrix"])["include"] == FULL
    assert out["skip"] == "false" and out["ref"] == ""


def test_the_nightly_runs_the_full_matrix_on_a_recent_trunk(tmp_path):
    code, out = plan(tmp_path, "schedule", commit_age_hours=29)
    assert code == 0
    assert json.loads(out["matrix"])["include"] == FULL
    assert out["skip"] == "false"
    assert out["ref"] == out["head"], "every cell must test the commit the plan job saw"


def test_the_nightly_skips_a_trunk_unchanged_for_30_hours(tmp_path):
    code, out = plan(tmp_path, "schedule", commit_age_hours=31)
    assert code == 0 and out["skip"] == "true"


def test_a_manual_run_gets_the_full_matrix(tmp_path):
    code, out = plan(tmp_path, "workflow_dispatch")
    assert code == 0
    assert json.loads(out["matrix"])["include"] == FULL
    assert out["skip"] == "false" and out["ref"] == ""


def test_an_unknown_event_gets_no_matrix(tmp_path):
    code, out = plan(tmp_path, "release")
    assert code != 0 and "matrix" not in out


def test_the_nightly_checks_out_the_trunk_and_runs_its_scripts(sdk):
    # Review 1, S5: main's copy of sdk.yml only checks the trunk out and calls scripts.
    assert sdk["env"]["TRUNK"] == TRUNK
    plan_steps = sdk["jobs"]["plan"]["steps"]
    assert plan_steps[0]["uses"].startswith(CHECKOUT)
    expected_ref = "${{ github.event_name == 'schedule' && env.TRUNK || '' }}"
    assert plan_steps[0]["with"]["ref"] == expected_ref
    assert plan_steps[1] == {
        "id": "pick",
        "env": {"EVENT": "${{ github.event_name }}"},
        "run": "bash scripts/ci_plan.sh",
    }
    test = sdk["jobs"]["test"]
    assert test["if"] == "needs.plan.outputs.skip != 'true'"
    assert test["strategy"]["matrix"] == "${{ fromJSON(needs.plan.outputs.matrix) }}"
    checkout, setup, run_all, mark, upload = test["steps"]
    assert checkout["uses"].startswith(CHECKOUT)
    assert checkout["with"]["ref"] == "${{ needs.plan.outputs.ref }}"
    assert setup["uses"].startswith(SETUP_PYTHON)
    assert setup["with"]["python-version"] == "${{ matrix.python }}"
    assert run_all["run"] == "bash scripts/ci_full.sh"
    assert run_all["env"] == {"GT_OS": "${{ matrix.os }}", "GT_PYTHON": "${{ matrix.python }}"}
    assert "continue-on-error" not in run_all and "continue-on-error" not in test
    # Platform evidence (wave 2): only a green cell, whose every earlier step passed,
    # marks itself and uploads the marker; neither step may run after a failure.
    assert mark["run"].startswith("python scripts/evidence/platform_matrix.py --mark ")
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert upload["with"]["name"] == "platform-cell-${{ matrix.os }}-${{ matrix.python }}"
    assert all("if" not in step and "continue-on-error" not in step for step in (mark, upload))


def test_ci_full_runs_every_check_and_stops_on_the_first_failure():
    script = (SCRIPTS / "ci_full.sh").read_text()
    assert "\nset -euo pipefail\n" in script
    assert "|| true" not in script
    for needed in (
        "--require-hashes",
        "python scripts/release_artifacts.py check",
        "uv sync --frozen --all-extras --group dev --group build --group observability",
        "uv run --frozen --group observability pytest\n",
        "uv run --frozen ruff check .",
        "uv run --frozen ruff format --check .",
        "uv run --frozen mypy\n",
        "uv run --frozen python scripts/smoke_dist.py\n",
        "export GT_REQUIRE_SPEC=1",
    ):
        assert needed in script, needed
    evaluations = re.findall(r"^uv run --frozen python evaluation/\S+", script, re.MULTILINE)
    assert len(evaluations) == 16


def test_ci_scripts_pass_shellcheck(workflows):
    try:
        shellcheck = workflows.fetch(
            workflows._pinned(workflows.SHELLCHECK, "shellcheck"), workflows.tools_dir()
        )
    except workflows.ToolError as error:
        skip_or_fail(f"cannot get the pinned shellcheck: {error}")
    for name in ("ci_full.sh", "ci_plan.sh"):
        result = subprocess.run([str(shellcheck), str(SCRIPTS / name)], capture_output=True)
        assert result.returncode == 0, result.stdout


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


# Each guard step of the `scripts` job, exactly (review 1, N2: a step with
# continue-on-error, `|| true` or another shell would pass on a broken guard).
GUARD_STEPS = {
    "Lint workflows (pinned actionlint and shellcheck)": (
        "python scripts/check_workflows.py",
        None,
    ),
    "Test gate scripts and structure guards": (
        "uv run --frozen --project sdk python -m pytest -q -p no:cacheprovider "
        "tests/platform tests/structure",
        None,
    ),
    "SDK layers import only downward (import-linter)": (
        "uv run --frozen lint-imports --no-cache",
        "sdk",
    ),
    "No detection logic outside sdk/": ("python scripts/check_duplication.py", None),
    "Every artifact carries VERSION": ("python scripts/check_version.py", None),
    "Test counts did not drop": (
        "uv run --frozen --project sdk python scripts/check_test_counts.py --github",
        None,
    ),
}


def test_the_scripts_job_runs_every_guard_exactly(platform):
    job = platform["jobs"]["scripts"]
    assert "continue-on-error" not in job
    steps = {step.get("name"): step for step in job["steps"]}
    for name, (command, directory) in GUARD_STEPS.items():
        step = steps[name]
        assert step["run"] == command, name
        assert step["if"] == "${{ !cancelled() }}", name
        assert step.get("working-directory") == directory, name
        assert "continue-on-error" not in step and "shell" not in step, name
    counts = steps["Test counts did not drop"]
    assert counts["env"] == {
        "GT_PUSH_BEFORE": "${{ github.event.before }}",
        "GT_DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
    }
    assert job["steps"][0]["uses"].startswith(CHECKOUT)
    assert job["steps"][0]["with"]["fetch-depth"] == 0, "the count guard reads the base"
    assert job["env"]["GT_REQUIRE_SPEC"] == "1", "a guard test must not skip silently in CI"
    assert job["runs-on"] == "ubuntu-latest"
    setup = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/setup-python@"))
    assert setup["with"]["python-version"] == "3.12"
    assert job.get("defaults") is None


# --- supply chain ---------------------------------------------------------------------------------


def test_every_action_is_pinned_to_a_commit_and_uv_to_hashes():
    # Review 1, N11 and N12.
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text()
        for ref in re.findall(r"uses:\s*([^\s#]+)", text):
            if re.fullmatch(r"\./\.github/workflows/[\w.-]+\.yml", ref):
                continue  # a reusable workflow of this repository, at the caller's own commit
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), f"{path.name}: {ref}"
        assert "pip install 'uv" not in text, path.name
        for line in text.splitlines():
            if "pip install" in line:
                assert "--require-hashes" in line, f"{path.name}: {line.strip()}"
        if "actions/checkout@" in text:
            assert text.count("persist-credentials: false") == text.count("actions/checkout@")
    requirements = (SCRIPTS / "ci-requirements.txt").read_text()
    assert re.search(r"^uv==\d+\.\d+\.\d+ \\$", requirements, re.MULTILINE)
    assert len(re.findall(r"--hash=sha256:[0-9a-f]{64}", requirements)) >= 5
