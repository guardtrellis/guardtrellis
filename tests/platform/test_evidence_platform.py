"""scripts/evidence/platform_matrix.py: platform evidence counts the full matrix's cells
that passed on this commit, from the markers the green cells leave.

The full matrix comes from scripts/ci_plan.sh itself (run for real). Each guard fails on a
planted violation; nothing is written outside ``tmp_path``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "scripts" / "evidence"
sys.path.insert(0, str(EVIDENCE))
import gt_evidence as ev  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


pm = _load("gt_evidence_platform", EVIDENCE / "platform_matrix.py")
rs = sys.modules.get("readiness_score_for_enforcement") or _load(
    "readiness_score_for_platform", ROOT / "scripts" / "readiness_score.py"
)
SHA = "ab" * 20
RUNNER = {"ubuntu-latest": "Linux", "macos-26": "macOS", "windows-2025": "Windows"}


@pytest.fixture(autouse=True)
def evidence_dir(monkeypatch, tmp_path) -> Path:
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    directory = tmp_path / "gates" / "evidence"
    directory.mkdir(parents=True)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", directory)
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    return directory


@pytest.fixture(scope="module")
def full() -> list[tuple[str, str]]:
    return pm.required_cells(ROOT)


def marker(directory: Path, os_label: str, python: str, **change) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    data = {
        "os": os_label,
        "python": python,
        "commit": SHA,
        "runner_os": RUNNER[os_label],
        "python_version": f"{python}.4",
        **change,
    }
    path = directory / f"cell-{os_label}-{python}.json"
    path.write_text(json.dumps(data))
    return path


def produce(cells: Path) -> tuple[int, dict | None]:
    out = ev.EVIDENCE_DIR / "platform.json"
    code = pm.main(["--cells", str(cells), "--out", str(out)])
    return code, (json.loads(out.read_text()) if out.exists() else None)


def test_the_full_matrix_is_three_oses_by_four_pythons(full):
    assert len(full) == 12
    assert {pm.family(o) for o, _ in full} == {"Linux", "macOS", "Windows"}


def test_every_green_cell_scores_ten(tmp_path, full):
    for os_label, python in full:
        marker(tmp_path / "cells", os_label, python)
    code, evidence = produce(tmp_path / "cells")
    assert code == 0 and evidence["metrics"] == {"cells_green": 12, "cells_required": 12}
    assert rs.score_platform(evidence["metrics"], {}) == 10.0


def test_a_pull_requests_one_cell_scores_one_of_twelve(tmp_path):
    marker(tmp_path / "cells", "ubuntu-latest", "3.12")
    code, evidence = produce(tmp_path / "cells")
    assert code == 1 and evidence["metrics"] == {"cells_green": 1, "cells_required": 12}
    assert rs.score_platform(evidence["metrics"], {}) == pytest.approx(0.83)


def test_a_failed_cell_has_no_marker_and_does_not_count(tmp_path, full):
    for os_label, python in full:
        if (os_label, python) != ("windows-2025", "3.14"):
            marker(tmp_path / "cells", os_label, python)
    code, evidence = produce(tmp_path / "cells")
    assert code == 1 and evidence["metrics"]["cells_green"] == 11
    cell = next(
        c for c in evidence["details"]["cells"] if c["os"] == "windows-2025" and c["python"] == "3.14"
    )
    assert cell["green"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"commit": "0" * 40},
        {"runner_os": "Linux", "os": "windows-2025"},
        {"python_version": "3.13.1"},
        {"os": "ubuntu-20.04"},
    ],
    ids=["another-commit", "wrong-runner", "wrong-python", "names-another-cell"],
)
def test_a_marker_that_does_not_fit_writes_nothing(tmp_path, change):
    os_label = change.get("os", "ubuntu-latest")
    path = marker(
        tmp_path / "cells", "windows-2025" if os_label == "windows-2025" else "ubuntu-latest", "3.12"
    )
    data = json.loads(path.read_text())
    data.update(change)
    path.write_text(json.dumps(data))
    stale = ev.EVIDENCE_DIR / "platform.json"
    stale.write_text("{}")
    code, evidence = produce(tmp_path / "cells")
    assert code == 2 and evidence is None and not stale.exists()


def test_a_cell_outside_the_full_matrix_or_a_stray_file_writes_nothing(tmp_path):
    cells = tmp_path / "cells"
    marker(cells, "ubuntu-latest", "3.12")
    (cells / "cell-ubuntu-latest-3.10.json").write_text(
        json.dumps({"os": "ubuntu-latest", "python": "3.10", "commit": SHA, "runner_os": "Linux"})
    )
    assert produce(cells) == (2, None)
    (cells / "cell-ubuntu-latest-3.10.json").unlink()
    (cells / "notes.txt").write_text("x")
    assert produce(cells) == (2, None)


def test_a_dirty_checkout_writes_nothing(tmp_path, monkeypatch, full):
    for os_label, python in full:
        marker(tmp_path / "cells", os_label, python)

    def dirty(root=ev.ROOT):
        raise ev.ProtocolViolation("the checkout has 1 uncommitted or untracked paths")

    monkeypatch.setattr(ev, "checkout", dirty)
    assert produce(tmp_path / "cells") == (2, None)


def test_a_plan_without_windows_is_a_definition_error(tmp_path):
    plan = tmp_path / "ci_plan.sh"
    text = (ROOT / "scripts" / "ci_plan.sh").read_text().replace(" windows-2025)", ")")
    plan.write_text(text)
    with pytest.raises(ev.EvidenceDefinitionError, match="Windows"):
        pm.required_cells(ROOT, plan)


def test_a_green_cell_marks_itself_with_its_commit(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t"}
    env |= {"GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=env)
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "c"],
        cwd=repo,
        check=True,
        env=env,
    )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True
    ).stdout.strip()
    monkeypatch.setenv("RUNNER_OS", "Linux")
    out = tmp_path / "mark"
    assert (
        pm.main(["--mark", str(out), "--os", "ubuntu-latest", "--python", "3.12", "--root", str(repo)]) == 0
    )
    data = json.loads((out / "cell-ubuntu-latest-3.12.json").read_text())
    assert data["commit"] == head and data["runner_os"] == "Linux"
    assert (
        pm.main(["--mark", str(out), "--os", "ubuntu-latest", "--python", "3.12", "--root", str(repo)]) == 2
    )
    assert pm.main(["--mark", str(out), "--os", "../x", "--python", "3.12", "--root", str(repo)]) == 2
