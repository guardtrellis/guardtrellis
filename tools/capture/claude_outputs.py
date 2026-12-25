"""Survey Claude Code's built-ins and check forced SDK replacements on a loopback model.

This is a coverage diagnostic, never a source of verified score entries. See README.md.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "sdk/.venv/bin/guardtrellis"
GOLDENS = ROOT / "sdk/tests/hooks/fixtures/claude_code_tool_responses.json"
ORIGINAL = "GTOriginalSyntheticText"
NOTICE = "GuardTrellis withheld this tool output"
# Never pass discovered names to the host as commands. Only these local cases run.
CASES = (
    "Read",
    "Bash",
    "Edit",
    "Write",
    "Write:update",
    "NotebookEdit",
    "ListAgents",
    "ToolSearch",
)
CONTROLS = ("Read", "ToolSearch")


def builtins(requests: list[dict[str, Any]]) -> set[str]:
    names = set()
    for request in requests:
        for tool in request["tools"]:
            name = tool["name"]
            if name == "DeferredToolPlaceholder" and tool.get("defer_loading") is True:
                continue
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", name):
                raise ValueError("Unrecognised tool descriptor")
            names.add(name)
    if not names:
        raise ValueError("No live tool inventory")
    return names


def fits(actual: Any, example: Any) -> bool:
    """Match object keys and JSON types, including repeated elements of arrays."""
    if type(actual) is not type(example):
        return False
    if isinstance(actual, dict):
        return actual.keys() == example.keys() and all(
            fits(value, example[key]) for key, value in actual.items()
        )
    if isinstance(actual, list):
        return all(any(fits(item, model) for model in example) for item in actual)
    return True


def known(tool: str, response: Any) -> bool:
    return any(
        key.split(":")[0] == tool and fits(response, sample)
        for key, sample in json.loads(GOLDENS.read_text()).items()
    )


def observe(tool: str, mode: str) -> None:
    """PostToolUse in the disposable profile. Only derived flags survive the trial."""
    event = json.load(sys.stdin)
    if event["tool_name"] != tool:
        print("{}")  # prerequisite Read before Edit or NotebookEdit
        return
    response = event["tool_response"]
    if mode == "mismatch":
        replacement = {"wrong_shape": NOTICE}
    else:
        # Force the real SDK's fail-closed path for every result, even clean ones.
        # Change only the input type, leaving the output and its type intact.
        event["tool_input"] = None
        run = subprocess.run(
            [CLI, "hook", "claude-code", "--protocol", "1"],
            input=json.dumps(event).encode(),
            capture_output=True,
            check=True,
            timeout=15,
        )
        replacement = json.loads(run.stdout)["hookSpecificOutput"]["updatedToolOutput"]
        if NOTICE not in json.dumps(replacement):
            raise ValueError("SDK did not withhold the result")
    with (Path.home() / "observation.json").open("x") as log:
        json.dump({"id": event["tool_use_id"], "known": known(tool, response)}, log)
    # Relay only the replacement. Additional context must not satisfy the assertion.
    result = {"hookEventName": "PostToolUse", "updatedToolOutput": replacement}
    print(json.dumps({"hookSpecificOutput": result}))


def witnessed(
    requests: list[dict[str, Any]], tool: str, observation: dict[str, Any], mismatch: bool
) -> bool:
    """Look only at the tool result paired with the observed call, never an assistant echo."""
    if not observation.get("known") or not observation.get("id"):
        return False
    call_id = observation["id"]
    calls, results = [], []
    for request in requests:
        for message in request["messages"]:
            content = message.get("content")
            if not isinstance(content, list):
                continue
            for block in content:
                if block["type"] == "tool_use" and block.get("name") == tool:
                    calls.append(block["id"])
                if block["type"] == "tool_result" and block.get("tool_use_id") == call_id:
                    results.append(block)
    if calls != [call_id] or len(results) != 1 or results[0].get("is_error"):
        return False
    value = results[0]["content"]
    text = json.dumps(value)
    if tool == "ToolSearch":
        # The client renders an empty match list as a fixed sentence, without the query.
        original = isinstance(value, list) and any(
            item.get("type") == "tool_reference" and item.get("tool_name") == "NotebookEdit"
            for item in value
        )
        return original if mismatch else isinstance(value, str) and "no match" in value.lower()
    if mismatch:
        return ORIGINAL in text and NOTICE not in text
    return NOTICE in text and ORIGINAL not in text


def plan(project: Path, case: str) -> list[tuple[str, dict[str, Any]]]:
    source = project / "trial.txt"
    source.write_text(ORIGINAL + "\n")
    read = {"file_path": str(source)}
    notebook = project / "sample.ipynb"
    cell = {
        "id": "cell0",
        "cell_type": "code",
        "source": ["print(1)"],
        "metadata": {},
        "execution_count": None,
        "outputs": [],
    }
    kernel = {"language": "python", "name": "python3", "display_name": "Python 3"}
    notebook.write_text(
        json.dumps(
            {
                "cells": [cell],
                "nbformat": 4,
                "nbformat_minor": 5,
                "metadata": {"kernelspec": kernel},
            }
        )
    )
    requests = {
        "Read": read,
        "Bash": {"command": "printf " + ORIGINAL},
        "Edit": {**read, "old_string": ORIGINAL, "new_string": "other"},
        "Write": {"file_path": str(project / "new.txt"), "content": ORIGINAL},
        "Write:update": {**read, "content": "other"},
        "NotebookEdit": {
            "notebook_path": str(notebook),
            "cell_id": "cell0",
            "new_source": f'print("{ORIGINAL}")',
            "cell_type": "code",
            "edit_mode": "replace",
        },
        "ListAgents": {},
        "ToolSearch": {"query": "select:NotebookEdit"},
    }
    turns = []
    if case in ("Edit", "Write:update", "NotebookEdit"):
        turns.append(("Read", {"file_path": str(notebook if case == "NotebookEdit" else source)}))
    return [*turns, (case.split(":")[0], requests[case])]


def exercise(client: str, case: str, mismatch: bool = False) -> tuple[set[str], bool]:
    from harness.realhosts import LOOPBACK_KEY, QUIET
    from harness.recorder import Recorder, Turn

    tool = case.split(":")[0]
    with tempfile.TemporaryDirectory() as directory, Recorder() as recorder:
        home = Path(directory).resolve()
        project = home / "project"
        project.mkdir()
        settings = home / ".claude" / "settings.json"
        settings.parent.mkdir()
        mode = "mismatch" if mismatch else "sdk"
        command = shlex.join(
            [sys.executable, "-I", str(Path(__file__).resolve()), "observe", tool, mode]
        )
        hook = {"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 25}]}
        settings.write_text(json.dumps({"hooks": {"PostToolUse": [hook]}}))
        env = {
            **QUIET,
            "HOME": str(home),
            "TMPDIR": str(home),
            "PATH": os.environ["PATH"],
            "LANG": "en_US.UTF-8",
            "ANTHROPIC_API_KEY": LOOPBACK_KEY,
            "ANTHROPIC_BASE_URL": recorder.url,
        }
        if tool != "ToolSearch":
            env["ENABLE_TOOL_SEARCH"] = "false"
        turns = plan(project, case)
        recorder.script(*(Turn(tool=t, tool_input=v) for t, v in turns), Turn(text="done"))
        args = [
            client,
            "-p",
            "Synthetic local test.",
            "--output-format",
            "json",
            "--strict-mcp-config",
            "--mcp-config",
            '{"mcpServers":{}}',
            "--allowedTools",
            ",".join(sorted({t for t, _ in turns})),
        ]
        run = subprocess.run(
            args, cwd=project, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=120
        )
        requests = [r.json() for r in recorder.model_requests()]
        offered = builtins(requests)
        path = home / "observation.json"
        if run.returncode or tool not in offered or not path.is_file():
            return offered, False
        return offered, witnessed(requests, tool, json.loads(path.read_text()), mismatch)


def evaluate(
    inventory: set[str], goldens: set[str], results: dict[str, bool], controls: dict[str, bool]
) -> dict[str, Any]:
    tested = {case.split(":")[0] for case in CASES if case in results}
    failures = sorted(case for case in CASES if not results.get(case))
    missing = sorted(inventory - goldens)
    untested = sorted(inventory - tested)
    bad_controls = sorted(case for case in CONTROLS if not controls.get(case))
    return {
        "inventory": sorted(inventory),
        "missing_goldens": missing,
        "unexercised": untested,
        "replacements": results,
        "mismatch_detected": controls,
        "complete": bool(inventory)
        and tested <= inventory
        and not (missing or untested or failures or bad_controls),
    }


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "observe":
        observe(*sys.argv[2:])
        return 0
    if len(sys.argv) != 1:
        raise SystemExit("Run this file without arguments")
    client = shutil.which("claude")
    if not client or not CLI.is_file():
        raise SystemExit("Use the installed CLI and the local SDK environment")
    sys.path.insert(0, str(ROOT / "e2e"))
    from harness.realhosts import QUIET

    with tempfile.TemporaryDirectory() as tmp:
        version = subprocess.check_output(
            [client, "--version"],
            env={**QUIET, "PATH": os.environ["PATH"], "HOME": tmp},
            cwd=tmp,
            text=True,
            timeout=30,
        ).strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+( \(Claude Code\))?", version):
        raise SystemExit("Unrecognised Claude Code version")
    inventory: set[str] = set()
    results: dict[str, bool] = {}
    controls: dict[str, bool] = {}
    for cases, dest, wrong in ((CASES, results, False), (CONTROLS, controls, True)):
        for case in cases:
            offered, dest[case] = exercise(client, case, mismatch=wrong)
            inventory.update(offered)
    examples = json.loads(GOLDENS.read_text())
    report = evaluate(inventory, {key.split(":")[0] for key in examples}, results, controls)
    report.update(
        version=version, observed_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    )
    print(json.dumps(report, indent=2))
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
