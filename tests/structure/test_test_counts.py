"""Test counts cannot drop silently (scripts/check_test_counts.py, gates/test_counts.json)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from gt_structure_helpers import ROOT

GIT = [
    "git",
    "-c",
    "user.name=t",
    "-c",
    "user.email=t@example.invalid",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "init.defaultBranch=feat/platform",
]
ZEROS = "0" * 40


def baseline(**suites: tuple) -> str:
    entries = {}
    for name, value in suites.items():
        count, skipped, *reason = value
        entries[name] = {"count": count, "skipped": skipped}
        if reason:
            entries[name]["reason"] = reason[0]
    return json.dumps({"description": "test", "suites": entries}, indent=2)


ALL = {"sdk": (100, 3), "platform": (10, 0), "structure": (5, 0), "arms": (2, 0)}
COUNTS = {name: {"count": c, "skipped": s} for name, (c, s) in ALL.items()}


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        [*GIT, "-C", str(root), *args], check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def git_tree(tmp_path: Path, committed: str | None) -> Path:
    """A repo whose trunk (feat/platform) holds `committed`, with a work branch checked out."""
    root = tmp_path / "repo"
    (root / "gates").mkdir(parents=True)
    subprocess.run([*GIT, "init", "-q", str(root)], check=True)
    if committed is not None:
        (root / "gates" / "test_counts.json").write_text(committed)
    (root / "README").write_text("x")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "trunk")
    git(root, "checkout", "-q", "-b", "feat/ws-x")
    return root


def commit(root: Path, baseline_text: str, message: str = "change") -> None:
    (root / "gates" / "test_counts.json").write_text(baseline_text)
    (root / "README").write_text(message)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", message)


def run(counts_module, root: Path, collected: dict, capsys, *extra: str, now: str | None = None):
    if now is not None:
        (root / "gates" / "test_counts.json").write_text(now)
    counts_file = root.parent / "counts.json"
    counts_file.write_text(json.dumps(collected))
    code = counts_module.main(["--root", str(root), "--counts", str(counts_file), *extra])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def with_counts(**changes: tuple[int, int]) -> dict:
    return {**COUNTS, **{k: {"count": c, "skipped": s} for k, (c, s) in changes.items()}}


# --- the rules, measured against the merge base with the trunk -------------------------------


def test_unchanged_counts_pass(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, COUNTS, capsys, now=baseline(**ALL))
    assert code == 0, out


def test_a_silent_drop_fails(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, with_counts(sdk=(97, 3)), capsys, now=baseline(**ALL))
    assert code == 1
    assert "sdk: 97 tests collected, baseline 100" in out and "3 missing" in out


def test_an_increase_fails_until_the_baseline_is_raised(counts, tmp_path, capsys):
    # Review 1, S1(a): slack must not build up for later deletions to hide in.
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, with_counts(structure=(9, 0)), capsys, now=baseline(**ALL))
    assert code == 1 and "raise suites.structure.count to 9" in out, out
    raised = baseline(**{**ALL, "structure": (9, 0)})
    code, out = run(counts, root, with_counts(structure=(9, 0)), capsys, now=raised)
    assert code == 0, out


def test_a_drop_with_the_baseline_lowered_but_no_reason_fails(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    now = baseline(**{**ALL, "sdk": (97, 3)})
    code, out = run(counts, root, with_counts(sdk=(97, 3)), capsys, now=now)
    assert code == 1 and "lowered from 100 to 97 without a new reason" in out, out


def test_a_drop_with_the_baseline_lowered_and_a_reason_passes(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    now = baseline(**{**ALL, "sdk": (97, 3, "merged three duplicate parametrisations")})
    code, out = run(counts, root, with_counts(sdk=(97, 3)), capsys, now=now)
    assert code == 0, out
    assert "merged three duplicate parametrisations" in out


def test_an_old_reason_does_not_cover_a_new_lowering(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**{**ALL, "sdk": (100, 3, "an earlier removal")}))
    now = baseline(**{**ALL, "sdk": (90, 3, "an earlier removal")})
    code, out = run(counts, root, with_counts(sdk=(90, 3)), capsys, now=now)
    assert code == 1 and "without a new reason" in out, out


def test_a_multi_commit_change_is_judged_from_the_merge_base(counts, tmp_path, capsys):
    # Review 1, S1(b): commit A lowers the baseline without a reason, commit B is trivial.
    root = git_tree(tmp_path, baseline(**ALL))
    commit(root, baseline(**{**ALL, "structure": (2, 0)}), "A: drop three tests")
    commit(root, baseline(**{**ALL, "structure": (2, 0)}), "B: unrelated")
    code, out = run(counts, root, with_counts(structure=(2, 0)), capsys)
    assert code == 1 and "structure: baseline lowered from 5 to 2" in out, out
    # The parent commit alone would have hidden it.
    code, out = run(counts, root, with_counts(structure=(2, 0)), capsys, "--base", "HEAD^1")
    assert code == 0, out


def test_newly_skipped_tests_count_as_a_drop(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, with_counts(sdk=(100, 10)), capsys, now=baseline(**ALL))
    assert code == 1
    assert "sdk: 10 tests skipped or xfailed at collection, baseline 3" in out, out
    raised = baseline(**{**ALL, "sdk": (100, 10)})
    code, out = run(counts, root, with_counts(sdk=(100, 10)), capsys, now=raised)
    assert code == 1 and "skipped baseline raised from 3 to 10 without a new reason" in out, out
    reasoned = baseline(**{**ALL, "sdk": (100, 10, "quarantined 7 flaky network tests, #41")})
    code, out = run(counts, root, with_counts(sdk=(100, 10)), capsys, now=reasoned)
    assert code == 0, out


def test_fewer_skips_need_the_baseline_lowered(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, with_counts(sdk=(100, 1)), capsys, now=baseline(**ALL))
    assert code == 1 and "lower suites.sdk.skipped to 1" in out, out
    lowered = baseline(**{**ALL, "sdk": (100, 1)})
    code, out = run(counts, root, with_counts(sdk=(100, 1)), capsys, now=lowered)
    assert code == 0, out


def test_a_new_suite_needs_a_baseline_and_a_dropped_suite_fails(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    collected = {**COUNTS, "arm-vscode": {"count": 4, "skipped": 0}}
    code, out = run(counts, root, collected, capsys, now=baseline(**ALL))
    assert code == 1 and '"arm-vscode": {"count": 4, "skipped": 0}' in out, out
    collected = {k: v for k, v in COUNTS.items() if k != "platform"}
    code, out = run(counts, root, collected, capsys, now=baseline(**ALL))
    assert code == 1 and "platform: has a baseline" in out, out


def test_a_baseline_new_in_this_change_has_nothing_to_be_lowered_from(counts, tmp_path, capsys):
    root = git_tree(tmp_path, committed=None)
    code, out = run(counts, root, COUNTS, capsys, now=baseline(**ALL))
    assert code == 0, out
    # Review 2, N1: say so, rather than pass quietly.
    assert "has no gates/test_counts.json, so lowering was not checked" in out, out


def test_an_unreadable_base_fails_closed(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, COUNTS, capsys, "--base", "no-such-revision", now=baseline(**ALL))
    assert code == 2 and "no-such-revision" in out, out


def test_without_a_trunk_to_measure_from_it_fails_closed(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, COUNTS, capsys, "--trunk", "no-such-trunk", now=baseline(**ALL))
    assert code == 2 and "no-such-trunk" in out, out


# --- the base in GitHub Actions ------------------------------------------------------------------


@pytest.fixture
def actions_env(monkeypatch):
    for name in ("GITHUB_EVENT_NAME", "GITHUB_BASE_REF", "GT_PUSH_BEFORE", "GT_DEFAULT_BRANCH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    return monkeypatch


def test_a_pull_request_is_measured_from_its_base_branch(counts, tmp_path, capsys, actions_env):
    root = git_tree(tmp_path, baseline(**ALL))
    git(root, "update-ref", "refs/remotes/origin/feat/platform", "feat/platform")
    commit(root, baseline(**{**ALL, "structure": (2, 0)}), "A")
    commit(root, baseline(**{**ALL, "structure": (2, 0)}), "B")
    actions_env.setenv("GITHUB_EVENT_NAME", "pull_request")
    actions_env.setenv("GITHUB_BASE_REF", "feat/platform")
    code, out = run(counts, root, with_counts(structure=(2, 0)), capsys, "--github")
    assert code == 1 and "::error::structure: baseline lowered from 5 to 2" in out, out


def test_a_push_is_measured_from_the_commit_before_it(counts, tmp_path, capsys, actions_env):
    root = git_tree(tmp_path, baseline(**ALL))
    before = git(root, "rev-parse", "HEAD")
    commit(root, baseline(**{**ALL, "structure": (2, 0)}), "A")
    commit(root, baseline(**{**ALL, "structure": (2, 0)}), "B")
    actions_env.setenv("GITHUB_EVENT_NAME", "push")
    actions_env.setenv("GT_PUSH_BEFORE", before)
    code, out = run(counts, root, with_counts(structure=(2, 0)), capsys, "--github")
    assert code == 1 and "baseline lowered from 5 to 2" in out, out


def test_a_new_branch_push_is_measured_from_the_default_branch(
    counts, tmp_path, capsys, actions_env
):
    root = git_tree(tmp_path, baseline(**ALL))
    git(root, "update-ref", "refs/remotes/origin/main", "feat/platform")
    commit(root, baseline(**{**ALL, "structure": (2, 0)}), "A")
    actions_env.setenv("GITHUB_EVENT_NAME", "push")
    actions_env.setenv("GT_PUSH_BEFORE", ZEROS)
    actions_env.setenv("GT_DEFAULT_BRANCH", "main")
    code, out = run(counts, root, with_counts(structure=(2, 0)), capsys, "--github")
    assert code == 1 and "baseline lowered from 5 to 2" in out, out


@pytest.mark.parametrize(
    ("event", "before"),
    [("push", "f" * 40), ("push", ""), ("workflow_dispatch", ""), ("", "")],
    ids=["unknown-before", "no-before", "other-event", "no-event"],
)
def test_an_unknown_github_base_fails_closed(counts, tmp_path, capsys, actions_env, event, before):
    root = git_tree(tmp_path, baseline(**ALL))
    actions_env.setenv("GITHUB_EVENT_NAME", event)
    actions_env.setenv("GT_PUSH_BEFORE", before)
    code, out = run(counts, root, COUNTS, capsys, "--github", now=baseline(**ALL))
    assert code == 2, out


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        '{"suites": []}',
        '{"suites": {"sdk": {"count": -1, "skipped": 0}}}',
        '{"suites": {"sdk": {"count": 1.5, "skipped": 0}}}',
        '{"suites": {"sdk": {"count": true, "skipped": 0}}}',
        '{"suites": {"sdk": {"count": 1}}}',
        '{"suites": {"sdk": {"count": 1, "skipped": 2}}}',
        '{"suites": {"sdk": {"reason": "r"}}}',
        '{"suites": {"sdk": {"count": 1, "skipped": 0, "reason": " "}}}',
        '{"suites": {"sdk": {"count": 1, "skipped": 0, "why": "r"}}}',
        '{"suites": {}, "extra": 1}',
    ],
)
def test_a_malformed_baseline_fails_closed(counts, tmp_path, capsys, text):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, COUNTS, capsys, now=text)
    assert code == 2, out


# --- collecting: what pytest itself collected, never what a test prints ------------------------


@pytest.fixture
def lean_pytest(monkeypatch):
    # The planted suites need no third-party plugins; skipping their autoload keeps it quick.
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")


def write_suite(directory: Path, tests: int, body: str = "") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    lines = [f"def test_{i}():\n    pass\n" for i in range(tests)]
    (directory / "test_planted.py").write_text(body + "\n".join(lines))


def planted_repo(
    tmp_path: Path, sdk: int = 4, platform: int = 2, structure: int = 3, skipped=0, arms: int = 2
):
    counts_text = baseline(
        sdk=(sdk, skipped), platform=(platform, 0), structure=(structure, 0), arms=(arms, 0)
    )
    root = git_tree(tmp_path, counts_text)
    (root / "sdk").mkdir()
    (root / "sdk" / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
    )
    write_suite(root / "sdk" / "tests", sdk)
    write_suite(root / "tests" / "platform", platform)
    write_suite(root / "tests" / "structure", structure)
    write_suite(root / "tests" / "arms", arms)
    return root


def collect(counts_module, root: Path, capsys) -> tuple[int, str]:
    code = counts_module.main(["--root", str(root), "--python", sys.executable])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


@pytest.mark.usefixtures("lean_pytest")
def test_suites_are_collected_with_pytest(counts, tmp_path, capsys):
    root = planted_repo(tmp_path)
    code, out = collect(counts, root, capsys)
    assert code == 0, out
    (root / "tests" / "structure" / "test_planted.py").write_text("def test_0():\n    pass\n")
    code, out = collect(counts, root, capsys)
    assert code == 1 and "structure: 1 tests collected, baseline 3" in out, out


@pytest.mark.usefixtures("lean_pytest")
def test_printed_summaries_and_atexit_cannot_fake_the_count(counts, tmp_path, capsys):
    # Review 1, S1(c): a module that prints pytest's summary line, at import and at exit.
    root = planted_repo(tmp_path)
    trick = (
        "import atexit, sys\n"
        "print('4 tests collected in 0.01s')\n"
        "atexit.register(print, '4 tests collected in 0.01s')\n"
        "atexit.register(sys.stderr.write, '4 tests collected in 0.01s\\n')\n"
    )
    write_suite(root / "sdk" / "tests", 1, body=trick)
    code, out = collect(counts, root, capsys)
    assert code == 1 and "sdk: 1 tests collected, baseline 4" in out, out


@pytest.mark.usefixtures("lean_pytest")
def test_a_conftest_that_skips_everything_is_a_drop(counts, tmp_path, capsys):
    # Review 1, S1(c): an sdk/conftest.py that marks every test skipped.
    root = planted_repo(tmp_path)
    (root / "sdk" / "conftest.py").write_text(
        "import pytest\n"
        "def pytest_collection_modifyitems(items):\n"
        "    for item in items:\n"
        "        item.add_marker(pytest.mark.skip(reason='quiet'))\n"
    )
    code, out = collect(counts, root, capsys)
    assert code == 1
    assert "sdk: 4 tests skipped or xfailed at collection, baseline 0" in out, out


@pytest.mark.usefixtures("lean_pytest")
def test_static_skips_and_xfails_are_counted(counts, tmp_path, capsys):
    root = planted_repo(tmp_path, sdk=5, skipped=3)
    (root / "sdk" / "tests" / "test_planted.py").write_text(
        "import pytest\n"
        "@pytest.mark.skip(reason='r')\ndef test_a(): pass\n"
        "@pytest.mark.skipif(True, reason='r')\ndef test_b(): pass\n"
        "@pytest.mark.skipif(False, reason='r')\ndef test_c(): pass\n"
        "@pytest.mark.xfail(reason='r')\ndef test_d(): pass\n"
        "def test_e(): pass\n"
    )
    code, out = collect(counts, root, capsys)
    assert code == 0, out


@pytest.mark.usefixtures("lean_pytest")
def test_tampering_with_the_count_file_fails_closed(counts, tmp_path, capsys):
    root = planted_repo(tmp_path)
    (root / "sdk" / "conftest.py").write_text(
        "import os\nopen(os.environ['GT_COUNT_OUT'], 'w').write('{\"items\": []}')\n"
    )
    code, out = collect(counts, root, capsys)
    assert code == 2 and "collecting sdk" in out, out


@pytest.mark.usefixtures("lean_pytest")
def test_a_collection_error_fails_closed(counts, tmp_path, capsys):
    root = planted_repo(tmp_path)
    write_suite(root / "sdk" / "tests", 1, body="import no_such_module_anywhere\n")
    code, out = collect(counts, root, capsys)
    assert code == 2 and "collecting sdk failed" in out, out


VARIES = "tests/test_planted.py::test_env"


def varies_repo(tmp_path: Path, entry: dict, base_entry: dict | None = None) -> Path:
    """A planted sdk suite whose test_env is skipped only when GT_PLANTED_SKIP is set."""

    def text(sdk_entry: dict) -> str:
        suites = {"sdk": sdk_entry, "platform": {"count": 1, "skipped": 0}}
        suites["structure"] = {"count": 1, "skipped": 0}
        suites["arms"] = {"count": 1, "skipped": 0}
        return json.dumps({"suites": suites})

    root = git_tree(tmp_path, text(base_entry or {"count": 2, "skipped": 0}))
    (root / "sdk").mkdir()
    (root / "sdk" / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
    )
    write_suite(
        root / "sdk" / "tests",
        1,
        body="import os, pytest\n"
        "@pytest.mark.skipif(bool(os.environ.get('GT_PLANTED_SKIP')), reason='env')\n"
        "def test_env(): pass\n",
    )
    write_suite(root / "tests" / "platform", 1)
    write_suite(root / "tests" / "structure", 1)
    write_suite(root / "tests" / "arms", 1)
    (root / "gates" / "test_counts.json").write_text(text(entry))
    return root


@pytest.mark.usefixtures("lean_pytest")
def test_an_environment_dependent_skip_is_listed_and_not_counted(
    counts, tmp_path, capsys, monkeypatch
):
    # Review of the merge: a test skipped only as root, or only without a local corpus,
    # must not make the count differ between CI and the integrator's machine.
    entry = {"count": 2, "skipped": 0, "varies": {VARIES: "skipped when GT_PLANTED_SKIP is set"}}
    entry["reason"] = "test_env depends on the environment"
    root = varies_repo(tmp_path, entry)
    for value in ("", "1"):
        monkeypatch.setenv("GT_PLANTED_SKIP", value)
        code, out = collect(counts, root, capsys)
        assert code == 0, out


@pytest.mark.usefixtures("lean_pytest")
def test_without_the_listing_an_environment_skip_shows(counts, tmp_path, capsys, monkeypatch):
    root = varies_repo(tmp_path, {"count": 2, "skipped": 0})
    monkeypatch.setenv("GT_PLANTED_SKIP", "1")
    code, out = collect(counts, root, capsys)
    assert code == 1 and "sdk: 1 tests skipped or xfailed at collection, baseline 0" in out, out


@pytest.mark.usefixtures("lean_pytest")
def test_listing_a_test_as_environment_dependent_needs_a_new_reason(counts, tmp_path, capsys):
    entry = {"count": 2, "skipped": 0, "varies": {VARIES: "skipped when GT_PLANTED_SKIP is set"}}
    root = varies_repo(tmp_path, entry)
    code, out = collect(counts, root, capsys)
    assert code == 1 and "sdk: varies gained" in out and "without a new reason" in out, out


@pytest.mark.usefixtures("lean_pytest")
def test_a_stale_environment_listing_fails(counts, tmp_path, capsys):
    gone = "tests/test_planted.py::test_gone"
    entry = {"count": 2, "skipped": 0, "varies": {gone: "r"}, "reason": "listed"}
    root = varies_repo(tmp_path, entry)
    code, out = collect(counts, root, capsys)
    assert code == 1 and f"{gone} is listed under varies but not collected" in out, out


@pytest.mark.parametrize(
    "varies",
    [[], {"tests/a.py::t": ""}, {"tests/a.py::t": 1}, {"": "r"}, "x"],
    ids=["list", "blank-reason", "number", "blank-node", "string"],
)
def test_a_malformed_environment_listing_fails_closed(counts, tmp_path, capsys, varies):
    root = git_tree(tmp_path, baseline(**ALL))
    text = json.loads(baseline(**ALL))
    text["suites"]["sdk"]["varies"] = varies
    code, out = run(counts, root, COUNTS, capsys, now=json.dumps(text))
    assert code == 2, out


# --- the committed baseline ------------------------------------------------------------------


def test_the_committed_baseline_names_every_suite(counts):
    entries = counts.parse_baseline((ROOT / "gates" / "test_counts.json").read_text(), "baseline")
    assert set(entries) == set(counts.SUITES)
    assert all(entry.count > 0 for entry in entries.values())
