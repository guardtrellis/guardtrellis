"""The conformance suite itself: it passes against this checkout's guardtrellis, and fails
against binaries that break the contract in the ways it exists to catch.

Run from the repository root with an interpreter that has the SDK installed:

    sdk/.venv/bin/python -m pytest -q tests/conformance

``GT_CONFORMANCE_BINARY`` points the first test at a built binary instead of
``python -m guardtrellis``. Fake binaries are scripts written under ``tmp_path``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("gt_conformance", HERE / "run.py")
assert spec is not None and spec.loader is not None
conformance = importlib.util.module_from_spec(spec)
sys.modules["gt_conformance"] = conformance
spec.loader.exec_module(conformance)


def _sdk_available() -> bool:
    return importlib.util.find_spec("guardtrellis") is not None


def _target() -> list[str]:
    binary = os.environ.get("GT_CONFORMANCE_BINARY")
    if binary:
        return ["--binary", binary]
    if not _sdk_available():
        pytest.skip("guardtrellis is not importable here; set GT_CONFORMANCE_BINARY")
    return ["--command", shlex.join([sys.executable, "-m", "guardtrellis"])]


def test_this_checkouts_guardtrellis_conforms(tmp_path, capsys):
    report = tmp_path / "report.json"
    status = conformance.main([*_target(), "--report", str(report)])
    printed = capsys.readouterr().out
    assert status == 0, printed
    result = json.loads(report.read_text())
    assert result["schema"] == 1 and result["counts"]["failed"] == 0
    groups = {case["group"] for case in result["cases"]}
    assert groups == {"version", "exit", "protocol", "hook"}
    # A versioned capture must exercise the same decisions as a documentation example.
    expected = {
        f"hook.{path.parent.name}.{path.stem}.{check}"
        for path in conformance.FIXTURES.glob("*/*.json")
        for check in ("answers", "planted", "audit-never-blocks")
    }
    assert {c["id"] for c in result["cases"] if c["group"] == "hook"} == expected
    # The report names cases and reasons only.
    assert "ghp_" not in report.read_text()


def test_copilot_plant_keeps_the_original_argument_format(tmp_path):
    plant = conformance._plants("marker", tmp_path)["copilot", "preToolUse"]
    args = {"command": "ls", "mode": "sync"}
    expected = {**args, "command": "echo marker"}
    assert plant({"toolArgs": args}) == {"toolArgs": expected}
    assert json.loads(plant({"toolArgs": json.dumps(args)})["toolArgs"]) == expected
    assert plant({"tool_input": args}) == {"tool_input": expected}
    assert args["command"] == "ls"


def _fake(tmp_path: Path, body: str) -> list[str]:
    script = tmp_path / "fake_guardtrellis.py"
    script.write_text(body, encoding="utf-8")
    return ["--command", shlex.join([sys.executable, str(script)])]


ECHO = """
import sys
data = sys.stdin.buffer.read()
sys.stdout.buffer.write(data.replace(b"\\n", b" ") + b"\\n")
"""

ALLOW_EVERYTHING = """
import json, sys
args = sys.argv[1:]
sys.stdin.buffer.read()
if args[:2] == ["version", "--json"]:
    print(json.dumps({"version": "9.9.9", "protocols": [1],
        "hosts": ["claude-code", "codex", "copilot", "cursor"],
        "policies": ["agent-default", "secrets", "privacy", "audit"],
        "build": {"frozen": True, "python": "3.12.0", "platform": "linux-x64"}}))
else:
    print("{}")
"""


def test_a_binary_that_echoes_its_input_fails(tmp_path, capsys):
    report = tmp_path / "report.json"
    assert conformance.main([*_fake(tmp_path, ECHO), "--report", str(report)]) == 1
    result = json.loads(report.read_text())
    leaked = [c for c in result["cases"] if c["reason"] == "planted text appears in the output"]
    assert leaked, "echoing the planted credential must fail"
    assert "ghp_" not in report.read_text()


def test_a_binary_that_allows_everything_fails(tmp_path, capsys):
    report = tmp_path / "report.json"
    assert conformance.main([*_fake(tmp_path, ALLOW_EVERYTHING), "--report", str(report)]) == 1
    failed = {c["id"] for c in json.loads(report.read_text())["cases"] if c["status"] == "failed"}
    # Version looks right, but nothing is ever blocked and malformed input exits 0.
    assert "version.json" not in failed
    assert "exit.hook-claude-code-invalid-json-is-2" in failed
    assert "hook.claude-code.UserPromptSubmit.planted" in failed
    assert "protocol.secret-is-blocked-at-utf16-offsets" in failed


def test_a_missing_binary_cannot_run_the_suite(tmp_path):
    assert conformance.main(["--binary", str(tmp_path / "nothing")]) == 2


def test_schema_cases_fail_without_jsonschema_unless_skips_are_allowed(tmp_path, monkeypatch):
    if not _sdk_available():
        pytest.skip("needs the SDK")
    monkeypatch.setattr(conformance, "_validator", lambda: None)
    target = _target()
    assert conformance.main([*target, "--only", "^protocol"]) == 1
    assert conformance.main([*target, "--only", "^protocol", "--allow-skips"]) == 0


def test_expectations_follow_the_decision_table():
    # The planted cases ask the decision table, so a table change moves them with it; every
    # action the table can ask of a host event has a response shape here.
    table = json.loads((conformance.SPEC / "decision-table.json").read_text())
    for host, events in table["host_events"].items():
        for event, spec in events.items():
            shapes = conformance.SHAPES[host][event]
            for policy in table["policies"]:
                for cls in table["policies"][policy][spec["kind"]]:
                    action = conformance.resolve(table, policy, host, event, cls)
                    assert action in ("log", "allow") or action in shapes, (host, event, action)


def test_the_report_is_never_written_through_a_planted_link(tmp_path, capsys):
    """Review nit 5: --report used write_text, which follows a link at the report path."""
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    report = tmp_path / "report.json"
    report.symlink_to(victim)
    argv = [*_fake(tmp_path, ALLOW_EVERYTHING), "--only", "^version[.]json$"]
    assert conformance.main([*argv, "--report", str(report)]) == 2
    assert victim.read_text(encoding="utf-8") == "keep" and report.is_symlink()
    assert "symbolic link" in capsys.readouterr().err
    real = tmp_path / "real.json"
    real.write_text("old", encoding="utf-8")
    assert conformance.main([*argv, "--report", str(real)]) == 0
    assert json.loads(real.read_text(encoding="utf-8"))["counts"]["passed"] == 1
