"""scripts/measure_latency.py (WS1.4b): the event it sends, the evidence it writes, and its
budget check. Fake CLIs are scripts under ``tmp_path``; nothing is written elsewhere."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import shlex
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ml = _load("measure_latency")
rs = _load("readiness_score")
TODAY = dt.date(2026, 12, 2)


@pytest.mark.parametrize("size", [1024, 10240, 10241, 65536])
def test_the_event_is_exactly_the_configured_size_and_a_valid_hook_event(size):
    data = ml.event_text(size)
    assert len(data) == size
    event = json.loads(data)
    assert event["hook_event_name"] == "PostToolUse" and event["tool_name"] == "Bash"
    assert "ghp_" not in event["tool_response"]["stdout"]


def _fake(tmp_path: Path, answer: str, delay: float = 0.0) -> str:
    script = tmp_path / "fake_cli.py"
    script.write_text(
        "import sys, time\n"
        "sys.stdin.buffer.read()\n"
        f"time.sleep({delay})\n"
        f"sys.stdout.write({answer!r})\n",
        encoding="utf-8",
    )
    return shlex.join([sys.executable, str(script)])


def _record(line: str) -> dict:
    return json.loads(line.strip().splitlines()[-1])


def test_a_run_reports_percentiles_and_merges_evidence_by_os_and_label(tmp_path, capsys):
    evidence = tmp_path / "evidence" / "latency.json"
    for label in ("interpreter", "frozen-onedir"):
        argv = ["--cmd", _fake(tmp_path, "{}\n"), "--label", label, "--runs", "5", "--warmup", "1"]
        assert ml.main([*argv, "--evidence", str(evidence)]) == 0
        record = _record(capsys.readouterr().out)
        assert record["runs"] == 5 and record["event_bytes"] == 10240
        assert record["min_ms"] <= record["p50_ms"] <= record["p95_ms"] <= record["max_ms"]
    data = json.loads(evidence.read_text())
    assert set(data["metrics"]["hook"][ml.os_name()]) == {"interpreter", "frozen-onedir"}
    # The envelope scripts/readiness_score.py reads for every evidence file.
    loaded = rs.load_evidence(
        evidence.parent, "latency", 30, dt.date.fromisoformat(data["measured_on"])
    )
    assert loaded is not None and loaded["metrics"] == data["metrics"]


def test_evidence_from_another_day_or_commit_is_replaced_not_mixed(tmp_path):
    path = tmp_path / "latency.json"
    record = {"label": "a", "os": "linux", "runs": 50, "event_bytes": 10240, "p95_ms": 1.0}
    ml.merge_evidence(path, record, TODAY, "c1")
    ml.merge_evidence(path, {**record, "label": "b"}, TODAY, "c1")
    assert set(json.loads(path.read_text())["metrics"]["hook"]["linux"]) == {"a", "b"}
    ml.merge_evidence(path, {**record, "label": "c"}, TODAY, "c2")
    assert set(json.loads(path.read_text())["metrics"]["hook"]["linux"]) == {"c"}


def test_evidence_is_never_written_through_a_planted_link(tmp_path):
    victim = tmp_path / "victim.json"
    victim.write_text("keep")
    link = tmp_path / "latency.json"
    link.symlink_to(victim)
    record = {"label": "a", "os": "linux", "runs": 50, "event_bytes": 10240}
    with pytest.raises(OSError, match="symbolic link"):
        ml.merge_evidence(link, record, TODAY, "c")
    assert victim.read_text() == "keep"


def test_over_budget_fails_the_check_and_a_wrong_answer_fails_the_run(tmp_path, capsys):
    slow = ["--cmd", _fake(tmp_path, "{}\n", delay=0.35), "--label", "slow"]
    assert ml.main([*slow, "--runs", "2", "--warmup", "0", "--check"]) == 1
    assert _record(capsys.readouterr().out)["within_budget"] is False
    wrong = ["--cmd", _fake(tmp_path, '{"decision": "block"}\n'), "--label", "x"]
    assert ml.main([*wrong, "--runs", "1", "--warmup", "0"]) == 2


def test_sets_keep_the_median_p95_and_list_every_set(tmp_path, capsys):
    """Review nit 6: the best of three sets flattered the gate; the median set counts."""
    argv = ["--cmd", _fake(tmp_path, "{}\n"), "--label", "x", "--runs", "3", "--warmup", "0"]
    assert ml.main([*argv, "--sets", "3"]) == 0
    record = _record(capsys.readouterr().out)
    assert len(record["sets_p95_ms"]) == 3
    assert record["p95_ms"] == sorted(record["sets_p95_ms"])[1]


def test_judge_best_takes_the_lowest_set_and_says_so(tmp_path, capsys):
    argv = ["--cmd", _fake(tmp_path, "{}\n"), "--label", "x", "--runs", "3", "--warmup", "0"]
    assert ml.main([*argv, "--sets", "3", "--judge", "best"]) == 0
    record = _record(capsys.readouterr().out)
    assert record["p95_ms"] == min(record["sets_p95_ms"])
    assert record["judged"] == "best"


def test_the_event_carries_non_ascii_text_so_the_scan_builds_its_normalised_view():
    """Review nit 6: ASCII-only output skipped the normalised view, the costlier path."""
    stdout = json.loads(ml.event_text(10240))["tool_response"]["stdout"]
    assert any(ord(character) > 127 for character in stdout)
    assert sum(ord(character) > 127 for character in stdout) >= 100


def test_a_relative_program_path_is_the_callers_not_the_temporary_homes(tmp_path, monkeypatch):
    """binaries.yml passes dist/guardtrellis/guardtrellis; the runs start in a temporary
    HOME, so the path is resolved against the directory the script was started in."""
    program = tmp_path / "dist" / "fake_cli"
    program.parent.mkdir()
    program.write_text(f"#!{sys.executable}\nimport sys\nsys.stdin.buffer.read()\nprint('{{}}')\n")
    program.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    argv = ["--cmd", "dist/fake_cli", "--label", "x", "--runs", "1", "--warmup", "0"]
    assert ml.main(argv) == 0


def test_out_appends_by_rename_and_never_through_a_planted_link(tmp_path, capsys):
    """Review nit 5: --out appended with open("a"), which follows a link."""
    argv = ["--cmd", _fake(tmp_path, "{}\n"), "--label", "x", "--runs", "1", "--warmup", "0"]
    out = tmp_path / "latency.jsonl"
    out.write_text('{"earlier": 1}\n', encoding="utf-8")
    assert ml.main([*argv, "--out", str(out)]) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == '{"earlier": 1}' and json.loads(lines[1])["label"] == "x"
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "linked.jsonl"
    link.symlink_to(victim)
    with pytest.raises(OSError, match="symbolic link"):
        ml.main([*argv, "--out", str(link)])
    assert victim.read_text(encoding="utf-8") == "keep" and link.is_symlink()


def test_every_run_has_its_own_home_and_xdg_directories(tmp_path, monkeypatch):
    """Nothing a measured hook writes (its audit record) may reach the real home: HOME and
    every XDG base directory point into the temporary home (common.md, 3 Dec incident)."""
    seen: list[dict[str, str]] = []

    def fake_run(argv, **kwargs):
        seen.append(kwargs["env"])

        class Done:
            returncode = 0
            stdout = b"{}\n"
            stderr = b""

        return Done()

    monkeypatch.setattr(ml.subprocess, "run", fake_run)
    ml.measure(["x"], b"{}", 1, 0, str(tmp_path / "home"))
    env = seen[0]
    for key in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        assert env[key].startswith(str(tmp_path / "home")), key
