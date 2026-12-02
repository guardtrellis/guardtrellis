"""Test counts cannot drop silently (scripts/check_test_counts.py, gates/test_counts.json)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import ROOT

GIT = [
    "git",
    "-c",
    "user.name=t",
    "-c",
    "user.email=t@example.invalid",
    "-c",
    "commit.gpgsign=false",
]


def baseline(**suites: int | tuple[int, str]) -> str:
    entries = {}
    for name, value in suites.items():
        count, reason = value if isinstance(value, tuple) else (value, None)
        entries[name] = {"count": count, **({"reason": reason} if reason else {})}
    return json.dumps({"description": "test", "suites": entries}, indent=2)


def git_tree(tmp_path: Path, committed: str | None) -> Path:
    root = tmp_path / "repo"
    (root / "gates").mkdir(parents=True)
    subprocess.run([*GIT, "init", "-q", str(root)], check=True)
    if committed is not None:
        (root / "gates" / "test_counts.json").write_text(committed)
        subprocess.run([*GIT, "-C", str(root), "add", "-A"], check=True)
    else:
        (root / "README").write_text("x")
        subprocess.run([*GIT, "-C", str(root), "add", "-A"], check=True)
    subprocess.run([*GIT, "-C", str(root), "commit", "-q", "-m", "base"], check=True)
    return root


def run(counts_module, root: Path, now: str, collected: dict[str, int], capsys, base="HEAD"):
    (root / "gates" / "test_counts.json").write_text(now)
    counts_file = root.parent / "counts.json"
    counts_file.write_text(json.dumps(collected))
    argv = ["--root", str(root), "--counts", str(counts_file)]
    if base:
        argv += ["--base", base]
    code = counts_module.main(argv)
    captured = capsys.readouterr()
    return code, captured.out + captured.err


ALL = {"sdk": 100, "platform": 10, "structure": 5}


# --- planted violations, end to end --------------------------------------------------


def test_unchanged_counts_pass(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**ALL), ALL, capsys)
    assert code == 0, out


def test_a_silent_drop_fails(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**ALL), {**ALL, "sdk": 97}, capsys)
    assert code == 1
    assert "sdk: 97 tests collected, baseline 100" in out and "3 missing" in out


def test_a_drop_with_the_baseline_lowered_but_no_reason_fails(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**{**ALL, "sdk": 97}), {**ALL, "sdk": 97}, capsys)
    assert code == 1 and "lowered from 100 to 97 without a new reason" in out, out


def test_a_drop_with_the_baseline_lowered_and_a_reason_passes(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    now = baseline(**{**ALL, "sdk": (97, "merged three duplicate parametrisations")})
    code, out = run(counts, root, now, {**ALL, "sdk": 97}, capsys)
    assert code == 0, out
    assert "lowered by 3: merged three duplicate parametrisations" in out


def test_an_old_reason_does_not_cover_a_new_lowering(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**{**ALL, "sdk": (100, "an earlier removal")}))
    now = baseline(**{**ALL, "sdk": (90, "an earlier removal")})
    code, out = run(counts, root, now, {**ALL, "sdk": 90}, capsys)
    assert code == 1 and "without a new reason" in out, out


def test_lowering_the_baseline_without_a_drop_still_needs_a_reason(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**{**ALL, "platform": 2}), ALL, capsys)
    assert code == 1 and "platform: baseline lowered from 10 to 2" in out, out


def test_a_lowered_baseline_still_fails_a_deeper_drop(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    now = baseline(**{**ALL, "sdk": (97, "removed three")})
    code, out = run(counts, root, now, {**ALL, "sdk": 90}, capsys)
    assert code == 1 and "sdk: 90 tests collected, baseline 97" in out, out


def test_an_increase_passes_with_a_reminder(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**ALL), {**ALL, "structure": 9}, capsys)
    assert code == 0
    assert "raise suites.structure.count to 9" in out


def test_a_new_suite_needs_a_baseline_and_a_dropped_suite_fails(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**ALL), {**ALL, "arm-vscode": 4}, capsys)
    assert code == 1 and 'add "arm-vscode": {"count": 4}' in out, out
    collected = {k: v for k, v in ALL.items() if k != "platform"}
    code, out = run(counts, root, baseline(**ALL), collected, capsys)
    assert code == 1 and "platform: has a baseline" in out, out


def test_a_baseline_new_in_this_change_has_nothing_to_be_lowered_from(counts, tmp_path, capsys):
    root = git_tree(tmp_path, committed=None)
    code, out = run(counts, root, baseline(**ALL), ALL, capsys)
    assert code == 0, out


def test_an_unreadable_base_fails_closed(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**ALL), ALL, capsys, base="no-such-revision")
    assert code == 2 and "fetch-depth" in out, out


def test_without_a_base_lowering_is_not_checked_and_says_so(counts, tmp_path, capsys):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(
        counts, root, baseline(**{**ALL, "sdk": 90}), {**ALL, "sdk": 90}, capsys, base=None
    )
    assert code == 0 and "lowering the baseline was not checked" in out


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        '{"suites": []}',
        '{"suites": {"sdk": {"count": -1}}}',
        '{"suites": {"sdk": {"count": 1.5}}}',
        '{"suites": {"sdk": {"count": true}}}',
        '{"suites": {"sdk": {"reason": "r"}}}',
        '{"suites": {"sdk": {"count": 1, "reason": " "}}}',
        '{"suites": {"sdk": {"count": 1, "why": "r"}}}',
        '{"suites": {}, "extra": 1}',
    ],
)
def test_a_malformed_baseline_fails_closed(counts, tmp_path, capsys, text):
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, text, ALL, capsys)
    assert code == 2, out


# --- collecting -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("tests/a.py::t\n\n2827 tests collected in 6.84s\n", 2827),
        ("1 test collected in 0.01s\n", 1),
        ("3/5 tests collected (2 deselected) in 0.10s\n", 3),
        ("no tests collected in 0.01s\n", 0),
        ("t.py::a[no tests collected]\nt.py::b\n\n2 tests collected in 0.1s\n", 2),
        ("9 tests collected in 0.1s\n\n== warnings ==\nx\n4 tests collected in 0.2s\n", 4),
    ],
    ids=["many", "one", "deselected", "none", "summary-text-in-a-node-id", "last-summary-wins"],
)
def test_pytest_summaries_are_parsed(counts, output, expected):
    assert counts.parse_collected(output) == expected


def test_output_without_a_summary_fails_closed(counts):
    with pytest.raises(counts.GuardError):
        counts.parse_collected("something else\n")


def write_suite(directory: Path, tests: int, body: str = "") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    lines = [f"def test_{i}():\n    pass\n" for i in range(tests)]
    (directory / "test_planted.py").write_text(body + "\n".join(lines))


@pytest.fixture
def lean_pytest(monkeypatch):
    # The planted suites need no plugins; skipping their autoload keeps these runs quick.
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")


@pytest.mark.usefixtures("lean_pytest")
def test_suites_are_collected_with_pytest(counts, tmp_path, capsys):
    root = tmp_path / "repo"
    (root / "gates").mkdir(parents=True)
    (root / "sdk").mkdir()
    (root / "sdk" / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
    )
    write_suite(root / "sdk" / "tests", 4)
    write_suite(root / "tests" / "platform", 2)
    write_suite(root / "tests" / "structure", 3)
    (root / "gates" / "test_counts.json").write_text(baseline(sdk=4, platform=2, structure=3))
    assert counts.main(["--root", str(root), "--python", sys.executable]) == 0, capsys.readouterr()
    (root / "tests" / "structure" / "test_planted.py").write_text("def test_0():\n    pass\n")
    assert counts.main(["--root", str(root), "--python", sys.executable]) == 1
    assert "structure: 1 tests collected, baseline 3" in capsys.readouterr().out


@pytest.mark.usefixtures("lean_pytest")
def test_a_collection_error_fails_closed(counts, tmp_path, capsys):
    root = tmp_path / "repo"
    (root / "gates").mkdir(parents=True)
    (root / "sdk").mkdir()
    write_suite(root / "sdk" / "tests", 1, body="import no_such_module_anywhere\n")
    write_suite(root / "tests" / "platform", 1)
    write_suite(root / "tests" / "structure", 1)
    (root / "gates" / "test_counts.json").write_text(baseline(sdk=1, platform=1, structure=1))
    assert counts.main(["--root", str(root), "--python", sys.executable]) == 2
    assert "collecting sdk failed" in capsys.readouterr().err


# --- the committed baseline ------------------------------------------------------------------


def test_the_committed_baseline_names_every_suite(counts):
    entries = counts.parse_baseline((ROOT / "gates" / "test_counts.json").read_text(), "baseline")
    assert set(entries) == set(counts.SUITES)
    assert all(entry.count > 0 for entry in entries.values())


def test_in_github_actions_drops_and_reminders_are_annotated(counts, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    root = git_tree(tmp_path, baseline(**ALL))
    code, out = run(counts, root, baseline(**ALL), {**ALL, "sdk": 99, "structure": 6}, capsys)
    assert code == 1
    assert "::error::sdk: 99 tests collected" in out
    assert "::notice::structure: 6 tests collected" in out
