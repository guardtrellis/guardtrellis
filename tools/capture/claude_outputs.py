"""Try every built-in tool of Claude Code and check forced SDK replacements on a loopback model.

This is a coverage diagnostic, never a source of verified score entries. See README.md.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import re
import select
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "sdk/.venv/bin/guardtrellis"
GOLDENS = ROOT / "sdk/tests/hooks/fixtures/claude_code_tool_responses.json"
ORIGINAL = "GTOriginalSyntheticText"
NOTICE = "GuardTrellis withheld this tool output"
SUBAGENT = "GTSyntheticSubagentTask"  # marks a request as the subagent's
# Never pass discovered names to the host as commands. Only these local cases run. Each has
# a pattern by which to tell the tool's own result in what the model reads.
SHOWS = {
    "Read": ORIGINAL,
    "Read:image": r'"type": "image"',
    "Read:notebook": ORIGINAL,
    "Glob": r"trial\.txt",
    "Grep:content": ORIGINAL,
    "Grep:files": r"trial\.txt",
    "Grep:count": r"trial\.txt:1",
    "Bash": ORIGINAL,
    "Bash:background": "running in background",
    "Bash:image": r'"type": "image"',
    "Edit": r"trial\.txt",
    "Write": r"new\.txt",
    "Write:update": r"trial\.txt",
    "NotebookEdit": ORIGINAL,
    "ListAgents": "[Aa]gent",
    "ToolSearch": "tool_reference",
    "Agent": ORIGINAL,
    "Agent:background": "launched successfully",
    "CronCreate": "Next run",
    "CronList": ORIGINAL,
    "CronDelete": "job [0-9a-f]{6}",
    "EnterWorktree": "gt-trial",
    "ExitWorktree:remove": "gt-trial",
    "ExitWorktree:keep": "gt-trial",
    "Monitor": "started .task [0-9a-z]{6}",
    "ReportFindings": "2 findings",
    "ScheduleWakeup": r"\(in [1-9]",
    "ScheduleWakeup:stop": "Loop stopped",
    "SendMessage": "Resuming agent",
    "Skill": "skill: trial",
    "TaskStop": "Successfully stopped",
    "WebFetch": ORIGINAL,
    "WebSearch": ORIGINAL,
    "Workflow": ORIGINAL,
    "AskUserQuestion": ORIGINAL,
    "EnterPlanMode": "Entered plan mode",
    "ExitPlanMode": "approved exiting plan mode",
}
# Offered in a terminal only: what the screen shows when it waits for the user's choice.
TERMINAL = {
    "AskUserQuestion": "Which one?",
    "EnterPlanMode": "Enter plan mode?",
    "ExitPlanMode": "Exit plan mode?",
}
CASES = tuple(SHOWS)
# Where no field of the result can carry the notice: what the model reads instead.
FIXED = {
    "ToolSearch": "[Nn]o match",
    "ReportFindings": "1 finding reported",
    "ScheduleWakeup": r"\(in 0s\)",
    "ScheduleWakeup:stop": r"\(in 0s\)",
}
# Claude Code takes any shape from SendMessage, so a wrong one proves nothing there.
CONTROLS = tuple(case for case in CASES if case != "SendMessage")
SEARCHED = ("ToolSearch", "Glob", "Grep")  # offered only with tool search on
PIXEL = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5E"
    "rkJggg=="
)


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
    if type(actual) in (int, float) and type(example) in (int, float):
        return True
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


def observe(tool: str, mode: str, cli: str) -> None:
    """PostToolUse in the disposable profile. Only derived flags and the ids a later call
    needs survive the trial."""
    event = json.load(sys.stdin)
    response = event["tool_response"]
    if event["tool_name"] != tool:  # a prerequisite, such as Read before Edit
        (Path.home() / "earlier.json").write_text(json.dumps(response))
        print("{}")
        return
    if mode == "mismatch":
        replacement = {"wrong_shape": NOTICE}
    else:
        # Force the real SDK's fail-closed path for every result, even clean ones.
        # Change only the input type, leaving the output and its type intact. "unread" takes
        # the output away too, as when the SDK cannot read the event.
        event["tool_input"] = None
        if mode == "unread":
            del event["tool_response"]
        run = subprocess.run(
            [*json.loads(cli), "hook", "claude-code", "--protocol", "1"],
            input=json.dumps(event).encode(),
            capture_output=True,
            check=True,
            timeout=15,
        )
        replacement = json.loads(run.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    with (Path.home() / "observation.json").open("x") as log:
        json.dump({"id": event["tool_use_id"], "known": known(tool, response)}, log)
    # Relay only the replacement. Additional context must not satisfy the assertion.
    result = {"hookEventName": "PostToolUse", "updatedToolOutput": replacement}
    print(json.dumps({"hookSpecificOutput": result}))


def witnessed(
    requests: list[dict[str, Any]], case: str, observation: dict[str, Any], mismatch: bool
) -> bool:
    """Look only at the tool result paired with the observed call, never an assistant echo."""
    if not observation.get("known") or not observation.get("id"):
        return False
    tool, call_id = case.split(":")[0], observation["id"]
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
    text = value if isinstance(value, str) else json.dumps(value)
    original = re.search(SHOWS[case], text) is not None
    if mismatch:
        return original and NOTICE not in text
    return re.search(FIXED.get(case, NOTICE), text) is not None and not original


def earlier(home: Path, *keys: str) -> str:
    """An id from the prerequisite's result."""
    result = json.loads((home / "earlier.json").read_text())
    return next(str(result[key]) for key in keys if key in result)


def plan(project: Path, case: str) -> list[tuple[str, Any]]:
    """The calls of a case, its own last; a function gives an input that needs an earlier id."""
    home = project.parent
    source = project / "trial.txt"
    source.write_text(ORIGINAL + "\n")
    read = {"file_path": str(source)}
    notebook = project / "sample.ipynb"
    cell = {
        "id": "cell0",
        "cell_type": "code",
        "source": ["print(1)"],
        "metadata": {},
        "execution_count": 1,
        "outputs": [{"output_type": "stream", "name": "stdout", "text": [ORIGINAL]}],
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
    (project / "dot.png").write_bytes(base64.b64decode(PIXEL))
    skill = project / ".claude" / "skills" / "trial" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: trial\ndescription: Synthetic trial.\n---\nSay hi.\n")
    image = "printf 'data:image/png;base64,%s' " + PIXEL
    agent = {"description": "trial", "prompt": SUBAGENT, "subagent_type": "general-purpose"}
    finding = {"file": "trial.txt", "line": 1, "summary": "one", "failure_scenario": "two"}
    question = {
        "question": "Which one?",
        "header": "Trial",
        "multiSelect": False,
        "options": [
            {"label": ORIGINAL, "description": "one"},
            {"label": "Other", "description": "two"},
        ],
    }
    script = f"export const meta = {{name: 'trial', description: '{ORIGINAL}', phases: []}}"
    requests: dict[str, Any] = {
        "Read": read,
        "Read:image": {"file_path": str(project / "dot.png")},
        "Read:notebook": {"file_path": str(notebook)},
        "Glob": {"pattern": "*.txt"},
        "Grep:content": {"pattern": ORIGINAL, "output_mode": "content"},
        "Grep:files": {"pattern": ORIGINAL},
        "Grep:count": {"pattern": ORIGINAL, "output_mode": "count"},
        "Bash": {"command": "printf " + ORIGINAL},
        "Bash:background": {"command": "printf " + ORIGINAL, "run_in_background": True},
        "Bash:image": {"command": image},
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
        "Agent": {**agent, "run_in_background": False},
        "Agent:background": {**agent, "run_in_background": True},
        "CronCreate": {"cron": "0 0 1 1 *", "prompt": ORIGINAL, "recurring": False},
        "CronList": {},
        "CronDelete": lambda: {"id": earlier(home, "id")},
        "EnterWorktree": {"name": "gt-trial"},
        "ExitWorktree:remove": {"action": "remove"},
        "ExitWorktree:keep": {"action": "keep"},
        "Monitor": {"description": "trial", "timeout_ms": 2000, "command": "echo hi"},
        "ReportFindings": {"findings": [finding, finding]},
        "ScheduleWakeup": {"delaySeconds": 60, "reason": "trial", "prompt": "hi", "noop": False},
        "ScheduleWakeup:stop": {"stop": True},
        "SendMessage": lambda: {"to": earlier(home, "agentId"), "message": SUBAGENT},
        "Skill": {"skill": "trial"},
        "TaskStop": lambda: {"task_id": earlier(home, "backgroundTaskId")},
        "WebFetch": {"url": "https://example.com/", "prompt": "Say it."},
        "WebSearch": {"query": "synthetic example"},
        "Workflow": {"script": script + "\nreturn 'hi'"},
        "AskUserQuestion": {"questions": [question]},
        "EnterPlanMode": {},
        "ExitPlanMode": {},
    }
    sleep = {"command": "sleep 20", "run_in_background": True}
    before: dict[str, tuple[str, Any]] = {
        "Edit": ("Read", read),
        "Write:update": ("Read", read),
        "NotebookEdit": ("Read", {"file_path": str(notebook)}),
        "CronList": ("CronCreate", requests["CronCreate"]),
        "CronDelete": ("CronCreate", requests["CronCreate"]),
        "ExitWorktree:remove": ("EnterWorktree", requests["EnterWorktree"]),
        "ExitWorktree:keep": ("EnterWorktree", requests["EnterWorktree"]),
        "SendMessage": ("Agent", requests["Agent:background"]),
        "TaskStop": ("Bash", sleep),
    }
    turns = [before[case]] if case in before else []
    return [*turns, (case.split(":")[0], requests[case])]


def exercise(
    client: str, case: str, mode: str = "sdk", cli: tuple[str, ...] = (str(CLI),)
) -> tuple[set[str], bool]:
    """Run one case in the real client. ``mode``: "sdk" and "unread" relay the SDK's withheld
    answer for a read and an unreadable event; "mismatch" is the control, a wrong shape."""
    from harness.realhosts import LOOPBACK_KEY, QUIET
    from harness.recorder import Recorder, Turn

    def aside(request: dict[str, Any]) -> Turn | None:
        """The requests of a subagent, and of WebFetch and WebSearch themselves."""
        messages, tools = request.get("messages") or [{}], request.get("tools") or []
        search = any(str(tool.get("type", "")).startswith("web_search") for tool in tools)
        if search or not tools or SUBAGENT in json.dumps(messages[0]):
            return Turn(text=ORIGINAL)
        return None

    tool = case.split(":")[0]
    with (
        tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory,
        Recorder() as recorder,
    ):
        home = Path(directory).resolve()
        project = home / "project"
        project.mkdir()
        settings = home / ".claude" / "settings.json"
        settings.parent.mkdir()
        command = shlex.join(
            [sys.executable, "-I", str(Path(__file__).resolve()), "observe", tool, mode]
            + [json.dumps(cli)]
        )
        hook = {"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 25}]}
        # The preflight would ask Anthropic about example.com with the made-up key.
        settings.write_text(
            json.dumps({"skipWebFetchPreflight": True, "hooks": {"PostToolUse": [hook]}})
        )
        env = {
            **QUIET,
            "HOME": str(home),
            "TMPDIR": str(home),
            "PATH": os.environ["PATH"],
            "LANG": "en_US.UTF-8",
            "ANTHROPIC_API_KEY": LOOPBACK_KEY,
            "ANTHROPIC_BASE_URL": recorder.url,
        }
        if tool not in SEARCHED:
            env["ENABLE_TOOL_SEARCH"] = "false"
        turns = plan(project, case)
        git = ["git", "-c", "user.name=trial", "-c", "user.email=trial@example.org"]
        for step in (["init", "-q"], ["add", "-A"], ["commit", "-q", "--no-gpg-sign", "-m", "x"]):
            subprocess.run([*git, *step], cwd=project, env=env, check=True, capture_output=True)
        recorder.aside = aside
        recorder.script(*(Turn(tool=t, tool_input=v) for t, v in turns), Turn(text="done"))
        prompt = "/loop say hi" if tool == "ScheduleWakeup" else "Synthetic local test."
        args = [
            client,
            *((prompt,) if tool in TERMINAL else ("-p", prompt, "--output-format", "json")),
            "--permission-mode",
            "plan" if tool == "ExitPlanMode" else "default",
            "--strict-mcp-config",
            "--mcp-config",
            '{"mcpServers":{}}',
            "--allowedTools",
            ",".join(sorted({t for t, _ in turns})),
        ]
        path = home / "observation.json"

        def answered() -> list[dict[str, Any]]:
            """The requests up to the first one that carries the observed result."""
            try:
                call_id = json.loads(path.read_text())["id"]
            except (FileNotFoundError, ValueError):
                return []
            requests = [r.json() for r in recorder.model_requests()]
            for index, request in enumerate(requests):
                if f'"tool_use_id": "{call_id}"' in json.dumps(request["messages"]):
                    return requests[: index + 1]
            return []

        # A scheduled wakeup or a watched command would keep the client running for minutes.
        # Stop it once the model has the result.
        if tool in TERMINAL:
            seen_before = {
                "hasCompletedOnboarding": True,
                "customApiKeyResponses": {"approved": [LOOPBACK_KEY[-20:]], "rejected": []},
                "projects": {str(project): {"hasTrustDialogAccepted": True}},
            }
            (home / ".claude.json").write_text(json.dumps(seen_before))
            run = terminal(args, project, env, TERMINAL[tool])
        else:
            quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL}
            run = subprocess.Popen(args, cwd=project, env=env, stderr=subprocess.DEVNULL, **quiet)
        wait(lambda: bool(answered()) or run.poll() is not None, 60)
        if run.poll() is None:
            run.terminate()
        try:
            run.wait(timeout=10)
        except subprocess.TimeoutExpired:
            run.kill()
            run.wait()
        requests = answered()
        offered = builtins([r for r in requests if aside(r) is None]) if requests else set()
        if tool not in offered:
            return offered, False
        seen = json.loads(path.read_text())
        # The conversation is repeated in every request: judge the first with the result.
        return offered, witnessed(requests[-1:], case, seen, mode == "mismatch")


def terminal(
    args: list[str], cwd: Path, env: dict[str, str], shown: str
) -> subprocess.Popen[bytes]:
    """The client in a terminal of its own. Once ``shown`` is on the screen, Enter takes the
    first choice, again every second until the client is stopped."""
    import fcntl
    import pty
    import termios

    screen, inner = pty.openpty()
    fcntl.ioctl(inner, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 160, 0, 0))
    ends = {"stdin": inner, "stdout": inner, "stderr": inner}
    env = {**env, "TERM": "xterm-256color"}
    run = subprocess.Popen(args, cwd=cwd, env=env, start_new_session=True, **ends)
    os.close(inner)

    def drive() -> None:
        drawn, pressed = b"", 0.0
        while run.poll() is None:
            if select.select([screen], [], [], 0.2)[0]:
                try:
                    drawn += os.read(screen, 65536)
                except OSError:
                    break
                continue  # until it has finished drawing
            # The client moves the cursor instead of printing spaces.
            text = re.sub(rb"\x1b\[[0-9;?<>=]*[a-zA-Z]|\s", b"", drawn).decode(errors="replace")
            if shown.replace(" ", "") in text and time.monotonic() - pressed > 1:
                os.write(screen, b"\r")
                pressed = time.monotonic()
        os.close(screen)

    threading.Thread(target=drive, daemon=True).start()
    return run


def wait(done: Callable[[], bool], seconds: float) -> None:
    end = time.monotonic() + seconds
    while not done() and time.monotonic() < end:
        time.sleep(0.1)


def survey(
    client: str, trials: list[tuple[str, str]], cli: tuple[str, ...] = (str(CLI),)
) -> dict[tuple[str, str], tuple[set[str], bool]]:
    """Each (case, mode) in its own disposable home, four at a time."""
    with ThreadPoolExecutor(4) as pool:
        found = pool.map(lambda trial: exercise(client, *trial, cli=cli), trials)
        return dict(zip(trials, found, strict=True))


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
    if len(sys.argv) == 5 and sys.argv[1] == "observe":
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
    trials = [(case, mode) for mode in ("sdk", "unread") for case in CASES]
    found = survey(client, trials + [(case, "mismatch") for case in CONTROLS])
    inventory = {name for offered, _ in found.values() for name in offered}
    results = {case: found[case, "sdk"][1] and found[case, "unread"][1] for case in CASES}
    controls = {case: found[case, "mismatch"][1] for case in CONTROLS}
    examples = json.loads(GOLDENS.read_text())
    report = evaluate(inventory, {key.split(":")[0] for key in examples}, results, controls)
    report.update(
        version=version, observed_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    )
    print(json.dumps(report, indent=2))
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
