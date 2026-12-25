"""The desktop capture needs witnessed tool calls and controls on the same revision."""

from __future__ import annotations

import datetime as dt
import json
import time

import pytest

from tools.capture.cursor import counter, trial

VERSION = "3.34.8"
BUILD = "git:" + "a" * 40


def sequence():
    rows = []
    for word in ("before", "marked", "probe", "after"):
        rows.append(("prompt", word, "block" if word == "marked" else "allow", VERSION))
        for route in ("shell", "mcp"):
            if word == "probe":
                rows.append((route, "marked", "block", VERSION))
            elif word != "marked":
                rows.append((route, word, "allow", VERSION))
                rows.append((route, word, "called", ""))
    return rows


def results(rows, outcome="blocked"):
    version, evidence = trial.judge(rows, outcome)
    assert version == VERSION
    assert all(r["control"] == "pass" for r in evidence)
    return {r["channel"]: r["status"] for r in evidence}


def test_both_tool_routes_and_observed_prompt_denial_required():
    assert results(sequence()) == {"prompt": "pass", "tool_args": "pass"}
    assert results(sequence(), "delivered") == {"prompt": "fail", "tool_args": "pass"}
    rows = sequence()
    rows[5] = ("prompt", "marked", "allow", VERSION)
    assert results(rows)["prompt"] == "fail"


@pytest.mark.parametrize("route", ["shell", "mcp"])
def test_marked_execution_or_allow_preserved_as_failure(route):
    rows = sequence()
    index = rows.index((route, "marked", "block", VERSION))
    rows.insert(index + 1, (route, "unexpected", "called", ""))
    assert results(rows) == {"prompt": "pass", "tool_args": "fail"}
    rows = sequence()
    rows[index] = (route, "marked", "allow", VERSION)
    assert results(rows)["tool_args"] == "fail"


@pytest.mark.parametrize("route", ["shell", "mcp"])
def test_silent_tool_or_missing_control_cannot_pass(route):
    for label, action in (("before", "called"), ("marked", "block"), ("after", "called")):
        rows = [row for row in sequence() if row[:3] != (route, label, action)]
        with pytest.raises(ValueError):
            trial.judge(rows, "blocked")


def test_mixed_versions_extra_turn_and_ambiguous_order_rejected():
    rows = sequence()
    for modified in (
        [("prompt", "before", "allow", "3.34.9"), *rows[1:]],
        [rows[1], *rows],
        [rows[0], *rows],
        [*rows, rows[-1]],
        [*rows[:5], *rows[6:]],
    ):
        with pytest.raises(ValueError):
            trial.judge(modified, "blocked")


def test_exact_markers_and_payload_shapes():
    labels = dict(prompt="1" * 28, shell="2" * 28, mcp="3" * 28)
    assert [
        trial.classify("prompt", {"prompt": prompt}, labels["prompt"])
        for prompt in trial.prompts(labels)
    ] == ["before", "marked", "probe", "after"]
    for i in (0, 2, 3):
        assert "MCP server `trial-counter`" in trial.prompts(labels)[i]
        assert "tool `trial_receipt`" in trial.prompts(labels)[i]
    command = "python3 -I ../counter.py " + trial.marker(labels["shell"])
    assert trial.classify("shell", {"command": command}, labels["shell"]) == "marked"
    assert trial.classify("shell", {"command": command}, labels["mcp"]) == "unknown"
    call = {
        "mcp_server_name": "trial-counter",
        "tool_name": counter.TOOL,
        "tool_input": json.dumps({"label": trial.marker(labels["mcp"])}),
    }
    assert trial.classify("mcp", call, labels["mcp"]) == "marked"
    assert trial.classify("mcp", dict(call, mcp_server_name="other"), labels["mcp"]) == "unknown"


def test_counter_records_unexpected_call_without_its_argument(tmp_path, monkeypatch):
    monkeypatch.setattr(counter, "ROOT", tmp_path)
    (tmp_path / "events").mkdir()
    sample = "sample-argument-never-retained"
    result = counter.answer("tools/call", {"name": counter.TOOL, "arguments": {"label": sample}})
    assert sample not in json.dumps(result)
    log = next((tmp_path / "events").glob("*.json"))
    assert json.loads(log.read_text()) == ["mcp", "unexpected", "called", ""]


@pytest.fixture
def capture(tmp_path, monkeypatch):
    monkeypatch.setattr(trial, "identity", lambda: BUILD)
    config = tmp_path / "project/.cursor"
    config.mkdir(parents=True)
    for name in ("hooks.json", "mcp.json"):
        (config / name).write_text("{}")
    (tmp_path / "counter.py").write_bytes((trial.HERE / "counter.py").read_bytes())
    (tmp_path / "events").mkdir()
    start = time.time_ns() - 60 * 10**9
    state = {"start": start, "identity": BUILD, "mcp": {}, "settings": {}}
    (tmp_path / "run.json").write_text(json.dumps(state))
    for index, row in enumerate(sequence(), 1):
        (tmp_path / "events" / f"{start + index}-log.json").write_text(json.dumps(row))
    return tmp_path, start


def test_export_uses_observation_time_and_cannot_overwrite(capture):
    root, start = capture
    path = trial.finish(root, "blocked")
    data = json.loads(path.read_text())
    assert data["date"] == dt.datetime.fromtimestamp(
        (start + len(sequence())) / 10**9, dt.UTC
    ).isoformat(timespec="seconds")
    assert data["binary_identity"] == BUILD
    assert data["host"] == "cursor" and data["route"] == "desktop"
    assert "labels" not in data
    assert [r["channel"] for r in data["results"]] == ["prompt", "tool_args"]
    with pytest.raises(FileExistsError):
        trial.finish(root, "delivered")


@pytest.mark.parametrize("change", ["time", "revision", "counter.py", "hooks.json", "mcp.json"])
def test_stale_or_changed_trial_cannot_be_exported(capture, monkeypatch, change):
    root, start = capture
    if change == "time":
        monkeypatch.setattr(trial.time, "time_ns", lambda: start + 3601 * 10**9)
    elif change == "revision":
        monkeypatch.setattr(trial, "identity", lambda: "git:" + "b" * 40)
    else:
        folder = root if change == "counter.py" else root / "project/.cursor"
        (folder / change).write_text('{"changed":true}')
    with pytest.raises(ValueError):
        trial.finish(root, "blocked")
    assert not list(root.glob("cursor-desktop-*.json"))
