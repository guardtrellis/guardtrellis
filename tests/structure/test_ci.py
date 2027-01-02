"""CI runs what docs/runbook.md ("CI and its cost") says, and runs every guard.

CI itself cannot run until the branches are pushed, so this checks the workflow files and
the scripts they call: the matrix scripts/ci_plan.sh picks for each event (run for real),
that a scheduled run only starts a run on the trunk (run for real with a stand-in gh), that
the sdk job's steps live in scripts/ci_full.sh, the branch filters, the required job names,
and that the `scripts` job runs every guard exactly as written. Workflows are linted by
actionlint in test_workflows.py.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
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
# The one job each workflow runs on its schedule: it starts the workflow on the trunk.
STARTERS = {"sdk.yml": "nightly", "mutation.yml": "weekly"}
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


def plan(tmp_path: Path, event: str) -> tuple[int, dict[str, str]]:
    """Run scripts/ci_plan.sh for an event."""
    output = tmp_path / "github_output"
    output.write_text("")
    result = subprocess.run(
        ["bash", str(SCRIPTS / "ci_plan.sh")],
        cwd=tmp_path,
        env={**os.environ, "EVENT": event, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
    )
    return result.returncode, dict(line.split("=", 1) for line in output.read_text().splitlines())


def start(tmp_path: Path, workflow: str, tip_age_hours: int | None) -> tuple[int, list[str]]:
    """Run the workflow's scheduled starter step as GitHub does (bash -e), with a stand-in gh
    whose trunk tip is that many hours old (None: the API call fails). Returns the exit code
    and every gh command line."""
    data = load(workflow)
    (step,) = data["jobs"][STARTERS[workflow]]["steps"]
    calls = tmp_path / "gh-calls"
    tip = "exit 1" if tip_age_hours is None else f"echo $(( $(date +%s) - {tip_age_hours * 3600} ))"
    gh = tmp_path / "bin" / "gh"
    gh.parent.mkdir()
    gh.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$*" >> {shlex.quote(str(calls))}\n'
        f'if [ "$1" = api ]; then {tip}; fi\n'
    )
    gh.chmod(0o755)
    path = f"{gh.parent}:{os.environ['PATH']}"
    env = {**os.environ, **data["env"], "GH_REPO": "o/r", "PATH": path}
    result = subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True)
    return result.returncode, calls.read_text().splitlines() if calls.exists() else []


# --- the schedule -------------------------------------------------------------------------


def test_a_pull_request_runs_linux_312_only(tmp_path):
    code, out = plan(tmp_path, "pull_request")
    assert code == 0
    assert json.loads(out["matrix"])["include"] == LINUX_312
    assert set(out) == {"matrix"}


def test_a_push_to_the_trunk_runs_three_oses_and_four_pythons(tmp_path):
    code, out = plan(tmp_path, "push")
    assert code == 0
    assert json.loads(out["matrix"])["include"] == FULL
    assert set(out) == {"matrix"}


def test_a_manual_run_gets_the_full_matrix(tmp_path):
    # The nightly is one too: the scheduled run starts the workflow on the trunk.
    code, out = plan(tmp_path, "workflow_dispatch")
    assert code == 0
    assert json.loads(out["matrix"])["include"] == FULL
    assert set(out) == {"matrix"}


@pytest.mark.parametrize("event", ["release", "schedule"])
def test_an_unknown_or_scheduled_event_gets_no_matrix(tmp_path, event):
    code, out = plan(tmp_path, event)
    assert code != 0 and "matrix" not in out


@pytest.mark.parametrize("workflow", sorted(STARTERS))
def test_a_scheduled_run_only_starts_a_run_on_the_trunk(workflow):
    # CodeQL, cache poisoning: a scheduled run has the default branch's context, so it
    # checks nothing out and runs no repo code; the run it starts has the trunk's own
    # context and tests its own commit, so no job names a ref.
    data = load(workflow)
    assert data["env"]["TRUNK"] == TRUNK and "schedule" in data["on"]
    jobs = dict(data["jobs"])
    starter = jobs.pop(STARTERS[workflow])
    assert starter["if"] == "github.event_name == 'schedule'"
    # sdk.yml's starter also reads the trunk tip's date; nothing else.
    reads = {"contents": "read"} if workflow == "sdk.yml" else {}
    assert starter["permissions"] == {"actions": "write", **reads}
    (step,) = starter["steps"]
    assert "uses" not in step
    assert step["env"] == {"GH_TOKEN": "${{ github.token }}", "GH_REPO": "${{ github.repository }}"}
    for name, job in jobs.items():
        assert "github.event_name != 'schedule'" in job["if"], name
        assert "ref" not in job.get("with", {}), name
        assert all("ref" not in s.get("with", {}) for s in job.get("steps", [])), name


def test_the_nightly_starts_sdk_on_a_trunk_changed_within_30_hours(tmp_path):
    code, calls = start(tmp_path, "sdk.yml", tip_age_hours=29)
    assert code == 0
    assert calls[0].startswith(f"api repos/o/r/commits/{TRUNK} --jq ")
    assert calls[1:] == [f"workflow run sdk.yml --ref {TRUNK}"]


def test_the_nightly_starts_nothing_on_a_trunk_unchanged_for_30_hours(tmp_path):
    code, calls = start(tmp_path, "sdk.yml", tip_age_hours=31)
    assert code == 0 and len(calls) == 1 and calls[0].startswith("api ")


def test_the_nightly_fails_visibly_when_the_trunk_cannot_be_read(tmp_path):
    code, calls = start(tmp_path, "sdk.yml", tip_age_hours=None)
    assert code != 0 and len(calls) == 1 and calls[0].startswith("api ")


def test_the_weekly_mutation_run_starts_on_the_trunk(tmp_path):
    # mutation.yml has no 30-hour rule: it runs every week.
    code, calls = start(tmp_path, "mutation.yml", tip_age_hours=None)
    assert code == 0 and calls == [f"workflow run mutation.yml --ref {TRUNK}"]


# --- reviews -----------------------------------------------------------------------------


def review_step(tmp_path, job, *, listing=None, api_exit=0, run_id="123", status="completed"):
    """Run the workflow's shell with no credentials and a recording stand-in for gh."""
    (step,) = load("protected-paths-rerun.yml")["jobs"][job]["steps"]
    gh = tmp_path / "gh"
    gh.write_text(
        """#!/usr/bin/env bash
echo "$*" >> calls
case "$*" in
    "api repos/o/r/contents/.github/workflows") echo "$LISTING"; exit "$API_EXIT" ;;
    "api repos/o/r/actions/workflows/protected-paths.yml/runs?"*) echo "$RUN_ID" ;;
    "api repos/o/r/actions/runs/123 --jq .status") echo "$STATUS" ;;
    "run rerun 123 --repo o/r") exit 0 ;;
    *) exit 99 ;;
esac
"""
    )
    gh.chmod(0o755)
    env = {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "REPO": "o/r",
        "HEAD_SHA": "a" * 40,
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "LISTING": json.dumps(listing),
        "API_EXIT": str(api_exit),
        "RUN_ID": run_id,
        "STATUS": status,
    }
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, (tmp_path / "calls").read_text().splitlines()


def workflow_files(*names):
    return [{"name": name, "type": "file"} for name in names]


def test_review_only_reruns_an_installed_check():
    data = load("protected-paths-rerun.yml")
    assert data["on"] == {"pull_request_review": {"types": ["submitted", "dismissed"]}}
    locate, rerun = data["jobs"]["locate"], data["jobs"]["rerun"]
    assert locate["permissions"] == {"contents": "read"}
    assert locate["outputs"]["installed"] == "${{ steps.probe.outputs.installed }}"
    assert locate["steps"][0]["id"] == "probe"
    assert rerun["needs"] == "locate" and rerun["if"] == "needs.locate.outputs.installed == 'true'"
    assert rerun["name"] == "re-run protected paths"
    for job in (locate, rerun):
        assert job["name"] != "protected paths"
        assert all("uses" not in step for step in job["steps"])


SDK_WORKFLOWS = ["ci.yml", "codeql.yml", "release.yml"]
SDK_WITH_DOCS = [*SDK_WORKFLOWS, "docs.yml"]
DIRECTORY = "api repos/o/r/contents/.github/workflows"


@pytest.mark.parametrize("names", [SDK_WORKFLOWS, SDK_WITH_DOCS], ids=["sdk", "sdk-with-docs"])
def test_review_before_the_platform_lands_only_reports_the_missing_check(tmp_path, names):
    result, calls = review_step(tmp_path, "locate", listing=workflow_files(*reversed(names)))
    assert result.returncode == 0 and calls == [DIRECTORY]
    assert (tmp_path / "output").read_text().strip() == "installed=false"
    assert "::notice::" in result.stdout
    summary = (tmp_path / "summary").read_text().lower()
    assert "no approval" in summary and "code owner review still applies" in summary


@pytest.mark.parametrize(
    "names",
    [
        ["platform.yml", "protected-paths.yml", "protected-paths-rerun.yml"],
        [*SDK_WITH_DOCS, "protected-paths.yml"],
    ],
    ids=["platform", "sdk-with-docs-and-check"],
)
def test_review_after_installation_enables_the_rerun(tmp_path, names):
    result, calls = review_step(tmp_path, "locate", listing=workflow_files(*names))
    assert result.returncode == 0 and calls == [DIRECTORY]
    assert (tmp_path / "output").read_text().strip() == "installed=true"
    assert not (tmp_path / "summary").exists()


@pytest.mark.parametrize(
    ("listing", "api_exit"),
    [
        (workflow_files(*SDK_WORKFLOWS), 1),
        (workflow_files(*SDK_WITH_DOCS), 1),
        ({"message": "Not Found"}, 1),
        ({"message": "Bad credentials"}, 0),
        ([], 0),
        (workflow_files("ci.yml"), 0),
        (workflow_files("platform.yml", "protected-paths-rerun.yml"), 0),
        (workflow_files(*SDK_WORKFLOWS, "other.yml"), 0),
        (workflow_files("ci.yml", "codeql.yml", "docs.yml"), 0),
        (workflow_files(*SDK_WITH_DOCS, "other.yml"), 0),
        (workflow_files(*SDK_WITH_DOCS, "docs.yml"), 0),
        ([*workflow_files(*SDK_WORKFLOWS), {"name": "docs.yml", "type": "dir"}], 0),
        ([{"name": "protected-paths.yml", "type": "dir"}], 0),
    ],
)
def test_review_cannot_infer_the_sdk_layout_from_an_error_or_unknown_listing(
    tmp_path, listing, api_exit
):
    result, calls = review_step(tmp_path, "locate", listing=listing, api_exit=api_exit)
    assert result.returncode != 0 and calls == [DIRECTORY]
    assert not (tmp_path / "output").exists()
    assert not (tmp_path / "summary").exists()


@pytest.mark.parametrize("run_id,status", [("", "completed"), ("123", "in_progress")])
def test_installed_check_without_a_completed_run_still_fails(tmp_path, run_id, status):
    result, calls = review_step(tmp_path, "rerun", run_id=run_id, status=status)
    assert result.returncode != 0
    assert ("still in_progress" if run_id else "event policy") in result.stdout
    assert all(call.startswith("api ") for call in calls)


def test_installed_check_reruns_the_completed_target_on_the_reviewed_head(tmp_path):
    result, calls = review_step(tmp_path, "rerun")
    assert result.returncode == 0
    assert "head_sha=" + "a" * 40 + "&event=pull_request_target" in calls[0]
    assert calls[1:] == ["api repos/o/r/actions/runs/123 --jq .status", "run rerun 123 --repo o/r"]


def test_the_sdk_jobs_run_the_repos_scripts(sdk):
    # Review 1, S5: the workflow only checks out and calls scripts.
    plan_steps = sdk["jobs"]["plan"]["steps"]
    assert plan_steps[0]["uses"].startswith(CHECKOUT)
    assert plan_steps[1] == {
        "id": "pick",
        "env": {"EVENT": "${{ github.event_name }}"},
        "run": "bash scripts/ci_plan.sh",
    }
    test = sdk["jobs"]["test"]
    assert test["if"] == "github.event_name != 'schedule'"
    assert test["strategy"]["matrix"] == "${{ fromJSON(needs.plan.outputs.matrix) }}"
    checkout, setup, run_all, mark, upload = test["steps"]
    assert checkout["uses"].startswith(CHECKOUT)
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
