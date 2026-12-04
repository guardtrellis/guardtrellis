"""scripts/evidence/install.py: install_to_block_seconds only for the OS the E2E run ran
on, and only when every agent host's quickstart passed there; no_python_required is never
claimed. OSes not measured are absent, so they count as not passing."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from test_evidence_enforcement import NOW, PLANTED, SHA, FakeRun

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


inst = _load("gt_evidence_install", EVIDENCE / "install.py")
rs = sys.modules.get("readiness_score_for_enforcement") or _load(
    "readiness_score_for_install", ROOT / "scripts" / "readiness_score.py"
)
THRESHOLDS = ev.load_thresholds()
TESTED = [h for h in inst.docs.QUICKSTARTS if h not in inst.docs.UNTESTABLE]


@pytest.fixture(autouse=True)
def evidence_dir(monkeypatch, tmp_path) -> Path:
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    directory = tmp_path / "gates" / "evidence"
    directory.mkdir(parents=True)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", directory)
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    return directory


def produce(tmp_path: Path, run: FakeRun) -> tuple[int, dict[str, Any] | None]:
    report = run.write(tmp_path / "e2e-report")
    out = ev.EVIDENCE_DIR / "install.json"
    code = inst.main(["--e2e-report", str(report), "--out", str(out)], now=NOW)
    return code, (json.loads(out.read_text()) if out.exists() else None)


def with_quickstarts(**seconds: object) -> FakeRun:
    run = FakeRun()
    for index, host in enumerate(TESTED):
        run.quickstart(host, seconds=seconds.get(host.replace("-", "_"), 1.0 + index))
    return run


def test_linux_only_is_an_honest_partial(tmp_path):
    code, evidence = produce(tmp_path, with_quickstarts())
    assert code == 0 and evidence["commit"] == SHA
    assert evidence["metrics"] == {
        "install_to_block_seconds": {"linux": 1.0 + len(TESTED) - 1},
        "no_python_required": False,
    }
    assert evidence["details"]["measured"]["not_measured"] == ["macos", "windows"]
    # macOS and Windows count as not passing; no Python-free install is claimed.
    assert rs.score_install(evidence["metrics"], THRESHOLDS) == pytest.approx(round(7 / 3, 2))
    assert PLANTED not in json.dumps(evidence)


def test_a_failed_quickstart_leaves_the_os_out(tmp_path):
    run = FakeRun()
    for host in TESTED:
        run.quickstart(host, "fail" if host == "copilot" else "pass")
    code, evidence = produce(tmp_path, run)
    assert code == 1 and evidence["metrics"]["install_to_block_seconds"] == {}
    assert rs.score_install(evidence["metrics"], THRESHOLDS) == 0.0


def test_over_the_limit_is_written_and_fails(tmp_path):
    limit = THRESHOLDS["install"]["max_seconds"]
    code, evidence = produce(tmp_path, with_quickstarts(cursor=limit + 1))
    assert code == 1 and evidence["metrics"]["install_to_block_seconds"] == {"linux": limit + 1}
    assert rs.score_install(evidence["metrics"], THRESHOLDS) == 0.0


@pytest.mark.parametrize("seconds", [None, "3", -1.0, float("nan"), True])
def test_a_quickstart_without_a_time_writes_nothing(tmp_path, seconds):
    stale = ev.EVIDENCE_DIR / "install.json"
    stale.write_text("{}")
    code, evidence = produce(tmp_path, with_quickstarts(codex=seconds))
    assert code == 2 and evidence is None and not stale.exists()


def test_another_build_or_os_writes_nothing(tmp_path):
    run = with_quickstarts()
    run.meta["identity"] = "git:" + "0" * 40
    assert produce(tmp_path, run) == (2, None)
    run = with_quickstarts()
    run.meta["platform"] = "sunos5"
    assert produce(tmp_path, run) == (2, None)
