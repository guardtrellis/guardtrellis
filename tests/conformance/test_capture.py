"""Conversion keeps each captured hook format and never replaces a reviewed fixture."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

CONVERT = Path(__file__).resolve().parents[2] / "tools" / "capture" / "to_fixtures.py"


def convert(tmp_path, *records):
    raw = tmp_path / "captures"
    raw.mkdir()
    for index, record in enumerate(records):
        (raw / f"{index}.json").write_text(json.dumps(record), encoding="utf-8")
    subprocess.run([sys.executable, str(CONVERT), str(raw), "--repo", str(tmp_path)], check=True)
    return sorted((tmp_path / "tests/fixtures/hosts").glob("*/*.json"))


def capture(host, event, **payload):
    return {
        "captured_from": {"method": "capture", "host_version": "1.2.3", "truncated": False},
        "host": host,
        "event": event,
        "payload": payload,
    }


def test_copilot_formats_and_repeat_runs_stay_distinct(tmp_path):
    original = tmp_path / "tests/fixtures/hosts/copilot/captured-1.2.3-userPromptSubmitted.json"
    original.parent.mkdir(parents=True)
    original.write_text("keep", encoding="utf-8")
    native = capture("copilot", "userPromptSubmitted", sessionId="raw-session", prompt="one")
    alias = capture(
        "copilot",
        "userPromptSubmitted",
        hook_event_name="UserPromptSubmit",
        session_id="raw-session",
        prompt="two",
    )
    paths = convert(tmp_path, native, alias, native)
    assert original.read_text(encoding="utf-8") == "keep"
    paths.remove(original)
    assert len(paths) == 3
    for path in paths:
        body = path.read_text(encoding="utf-8")
        assert "raw-session" not in body
        data = json.loads(body)
        assert data["event"] == "userPromptSubmitted"
        assert (".snake_case" in path.name) == (data["payload"]["prompt"] == "two")


def test_call_ids_and_read_event(tmp_path):
    shell = capture(
        "copilot",
        "preToolUse",
        toolName="bash",
        toolCallId="raw-call",
        toolArgs={"command": "ls", "tool_call_id": "raw-call", "turnId": "raw-turn"},
    )
    read = capture("claude-code", "PreToolUse", tool_name="Read", tool_use_id="raw-read")
    first, second = convert(tmp_path, read, shell)
    assert json.loads(first.read_text(encoding="utf-8"))["event"] == "PreToolUse:Read"
    payload = json.loads(second.read_text(encoding="utf-8"))["payload"]
    assert payload["toolCallId"] == payload["toolArgs"]["tool_call_id"]
    assert "raw-" not in str(payload)


def test_session_and_project_names_do_not_survive_in_paths(tmp_path):
    read = capture(
        "claude-code",
        "PreToolUse",
        session_id="raw-session",
        transcript_path="/temp/profile/raw-project/raw-session.jsonl",
        cwd="/temp/raw-project",
        tool_name="Read",
        tool_input={"file_path": "/temp/raw-project/control.txt"},
    )
    (path,) = convert(tmp_path, read)
    payload = json.loads(path.read_text(encoding="utf-8"))["payload"]
    assert "raw-" not in str(payload)
    assert payload["transcript_path"] == "/home/user/transcript.jsonl"
    assert payload["cwd"] == "/home/user/my-project"
    assert payload["tool_input"]["file_path"] == "/home/user/my-project/control.txt"


@pytest.mark.parametrize("bad", ["unparsed", "truncated", "missing-version"])
def test_incomplete_capture_is_never_a_fixture(tmp_path, bad):
    record = capture("copilot", "preToolUse", toolName="bash")
    if bad == "truncated":
        record["captured_from"]["truncated"] = True
    elif bad == "missing-version":
        record["captured_from"]["host_version"] = None
    else:
        record["payload"] = {"_unparsed": "unreviewed"}
    with pytest.raises(subprocess.CalledProcessError):
        convert(tmp_path, record)
    assert not list((tmp_path / "tests/fixtures/hosts").glob("*/*.json"))
