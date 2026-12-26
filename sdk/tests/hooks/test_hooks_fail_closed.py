"""Fail closed: for every host event, an event the hook cannot decide gets the host's block
or deny response where the event allows one, and exit status 2 (docs/spec/hook-cli.md);
an answer that replaces tool output exits 0, since hosts read stdout only then.

Each host event is run through at least five malformed cases (invalid JSON, not an object,
a missing field, a wrong type, invalid UTF-8, empty input, an unknown event, an oversized
event, unreadable stdin), an exception inside the engine and an engine scan error, and the
internal deadline. A runtime-generated credential is planted in each payload, and must
never reach stdout or stderr.
"""

from __future__ import annotations

import io
import json
import os
import random
import string
import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any

import pytest
from hookutil import Streams, hook_args, load_fixture

from guardtrellis import cli, engine
from guardtrellis.cli import hook
from guardtrellis.hooks import _paths
from guardtrellis.models import Decision, DecisionAction


def _secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


SECRET = _secret()


def _deny_cc(out: dict[str, Any]) -> bool:
    return out.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"


def _cursor_deny(out: dict[str, Any]) -> bool:
    return out.get("permission") == "deny"


def _replaced(key: str) -> Callable[[dict[str, Any]], bool]:
    return lambda out: key in out.get("hookSpecificOutput", out)


# host -> event key -> (fixture, field to break, check of the event's own fail-closed shape).
# A check of None means the event cannot block (the response is advisory or empty).
EVENTS: dict[str, dict[str, tuple[str, str, Callable[[dict[str, Any]], bool] | None]]] = {
    "claude-code": {
        "UserPromptSubmit": (
            "UserPromptSubmit",
            "prompt",
            lambda out: out.get("decision") == "block",
        ),
        "UserPromptSubmit:file": (
            "UserPromptSubmit__file",
            "prompt",
            lambda out: out.get("decision") == "block",
        ),
        "PreToolUse": ("PreToolUse", "tool_input", _deny_cc),
        "PreToolUse:Read": ("PreToolUse__Read", "tool_input", _deny_cc),
        "PostToolUse": ("PostToolUse", "tool_name", _replaced("updatedToolOutput")),
        "PostToolUseFailure": ("PostToolUseFailure", "error", None),
    },
    "codex": {
        "UserPromptSubmit": (
            "UserPromptSubmit",
            "prompt",
            lambda out: out.get("decision") == "block",
        ),
        "PreToolUse": ("PreToolUse", "tool_input", _deny_cc),
        "PreToolUse:view_image": ("PreToolUse__view_image", "tool_input", _deny_cc),
        "PostToolUse": ("PostToolUse", "tool_name", lambda out: out.get("decision") == "block"),
    },
    "copilot": {
        # Config-file hooks' output on prompts is dropped: nothing can block them.
        "userPromptTransformed": (
            "userPromptTransformed",
            "transformedPrompt",
            lambda out: "GuardTrellis" in out.get("modifiedTransformedPrompt", ""),
        ),
        "preToolUse": (
            "preToolUse",
            "toolName",
            lambda out: out.get("permissionDecision") == "deny",
        ),
        "preToolUse:view": (
            "preToolUse__view",
            "toolArgs",
            lambda out: out.get("permissionDecision") == "deny",
        ),
        "postToolUse": ("postToolUse", "toolResult", _replaced("modifiedResult")),
    },
    "cursor": {
        "beforeSubmitPrompt": (
            "beforeSubmitPrompt",
            "prompt",
            lambda out: out.get("continue") is False,
        ),
        "preToolUse": ("preToolUse", "tool_input", _cursor_deny),
        "beforeReadFile": ("beforeReadFile", "content", _cursor_deny),
        "beforeTabFileRead": ("beforeTabFileRead", "content", _cursor_deny),
        "beforeShellExecution": ("beforeShellExecution", "command", _cursor_deny),
        "beforeMCPExecution": ("beforeMCPExecution", "tool_input", _cursor_deny),
        "postToolUse:mcp": (
            "postToolUse__mcp",
            "tool_output",
            _replaced("updated_mcp_tool_output"),
        ),
        # Which postToolUse is MCP output is not documented: every one is decided as MCP.
        "postToolUse": ("postToolUse", "tool_output", _replaced("updated_mcp_tool_output")),
        # Cursor cannot replace shell output: this answers {} and exits 2.
        "afterShellExecution": ("afterShellExecution", "output", None),
    },
}
# What a host answers when it cannot even tell which event it got.
GENERIC: dict[str, Callable[[dict[str, Any]], bool]] = {
    "claude-code": lambda out: out.get("decision") == "block",
    "codex": lambda out: out.get("decision") == "block",
    "copilot": lambda out: out.get("permissionDecision") == "deny",
    "cursor": lambda out: out.get("permission") == "deny" and out.get("continue") is False,
}
# Hosts whose camelCase payloads carry no event name: the hook config passes --event.
FLAG_EVENT = {"copilot"}


def rows() -> list[tuple[str, str]]:
    return [(host, event) for host, events in EVENTS.items() for event in events]


def _event(host: str, event: str, flagged: bool = True) -> tuple[dict[str, Any], str | None]:
    """The fixture with a planted secret, and the --event install writes for it."""
    fixture, _, _ = EVENTS[host][event]
    payload = load_fixture(f"{host}/{fixture}.json")["payload"]
    planted = {**payload, "planted": SECRET}
    flag = event.split(":")[0] if flagged or host in FLAG_EVENT else None
    return planted, flag


def _broken(host: str, event: str, case: str, flagged: bool = True) -> tuple[bytes, str | None]:
    payload, flag = _event(host, event, flagged)
    field = EVENTS[host][event][1]
    if case == "invalid_json":
        return b'{"prompt": "' + SECRET.encode() + b'", ', flag
    if case == "not_object":
        return json.dumps([payload]).encode(), flag
    if case == "missing_field":
        return json.dumps({k: v for k, v in payload.items() if k != field}).encode(), flag
    if case == "wrong_type":
        return json.dumps({**payload, field: 12345}).encode(), flag
    if case == "invalid_utf8":
        return json.dumps(payload).encode()[:-1] + b',"x":"\xff\xfe"}', flag
    if case == "empty":
        return b"", flag
    if case == "unknown_event":
        if flag is not None:
            return json.dumps(payload).encode(), "notAnEvent"
        return json.dumps({**payload, "hook_event_name": "NotAnEvent"}).encode(), flag
    if case == "non_finite":
        return json.dumps(payload).encode()[:-1] + b',"n":NaN}', flag
    raise AssertionError(case)


CASES = [
    "invalid_json",
    "not_object",
    "missing_field",
    "wrong_type",
    "invalid_utf8",
    "empty",
    "unknown_event",
    "non_finite",
]
# Cases after which the hook still knows the event, and so answers in its own shape.
KNOWN_EVENT = {"missing_field", "wrong_type"}


# Events whose fail-closed answer replaces the tool output: hosts apply it only on exit 0.
REPLACING = {
    ("claude-code", "PostToolUse"),
    ("codex", "PostToolUse"),
    ("copilot", "postToolUse"),
    ("cursor", "postToolUse:mcp"),
    ("cursor", "postToolUse"),
    ("copilot", "userPromptTransformed"),  # the prompt itself
}


def expected_status(host: str, event: str, identified: bool) -> int:
    """Exit 0 when the answer replaces tool output, or a Copilot prompt, of an identified
    event, else 2."""
    return 0 if identified and (host, event) in REPLACING else 2


def _check(host: str, event: str, case: str, proc: Any, known: bool) -> None:
    assert proc.returncode == expected_status(host, event, known), (host, event, case)
    text = (proc.stdout + proc.stderr).decode(errors="replace")
    assert SECRET not in text
    lines = proc.stdout.decode().splitlines()
    assert len(lines) == 1
    out = json.loads(lines[0])
    assert isinstance(out, dict)
    own = EVENTS[host][event][2]
    if known:
        assert own is None or own(out), (host, event, case, out)
    else:
        # A guessed event (sniffed from broken content) shapes the answer but never the
        # exit status.
        assert GENERIC[host](out) or own is None or own(out), (host, event, case, out)
    assert proc.stderr.startswith(b"guardtrellis: ") and proc.stderr.count(b"\n") == 1


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("host,event", rows())
def test_malformed_events_fail_closed_with_exit_2(run_hook, host, event, case):
    """As installed: --event names the event, so it is known however broken stdin is."""
    data, flag = _broken(host, event, case)
    proc = run_hook(host, data, event=flag)
    _check(host, event, case, proc, case != "unknown_event")


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("host,event", [r for r in rows() if r[0] not in FLAG_EVENT])
def test_malformed_events_without_event_flag_still_fail_closed(run_hook, host, event, case):
    """Run by hand, without --event: only a payload that names its event counts."""
    data, flag = _broken(host, event, case, flagged=False)
    proc = run_hook(host, data, event=flag)
    _check(host, event, case, proc, case in KNOWN_EVENT)


@pytest.mark.parametrize("host,event", rows())
def test_an_oversized_event_is_not_read_and_fails_closed(run_hook, host, event):
    payload, flag = _event(host, event)
    data = json.dumps({**payload, "pad": "x" * hook.MAX_EVENT_BYTES}).encode()
    proc = run_hook(host, data, event=flag)
    _check(host, event, "oversized", proc, True)
    assert b"too_large" in proc.stderr


@pytest.mark.skipif(os.name == "nt", reason="closes the child's descriptor 0")
@pytest.mark.parametrize("host", sorted(EVENTS))
def test_unreadable_stdin_fails_closed(env, tmp_path, host):
    flag = ["--event", "preToolUse"] if host in FLAG_EVENT else []
    proc = subprocess.run(
        [sys.executable, "-m", "guardtrellis", "hook", host, "--protocol", "1", *flag],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
        preexec_fn=lambda: os.close(0),
    )
    assert proc.returncode == 2 and len(proc.stdout.splitlines()) == 1


@pytest.mark.parametrize("host", sorted(EVENTS))
@pytest.mark.parametrize(
    "argv",
    [
        ["--protocol", "2"],
        [],
        ["--protocol", "1", "--policy", "lenient"],
        ["--protocol", "1", "--frobnicate"],
        ["--protocol", "1", "--protocol", "1"],
    ],
)
def test_bad_arguments_fail_closed_before_reading(monkeypatch, isolate, host, argv):
    first = next(iter(EVENTS[host]))
    payload, flag = _event(host, first)
    streams = Streams(json.dumps(payload).encode())
    for name in ("stdin", "stdout", "stderr"):
        wrapper = io.TextIOWrapper(getattr(streams, name), encoding="utf-8", write_through=True)
        monkeypatch.setattr(sys, name, wrapper)
    status = cli.main(["hook", host, *argv, *(["--event", flag] if flag else [])])
    assert status == expected_status(host, first, True) and streams.stdin.tell() == 0
    out = streams.output()
    own = EVENTS[host][first][2]
    assert GENERIC[host](out) or own is None or own(out)


def test_an_unknown_host_blocks_generically_with_exit_2(run_hook):
    proc = run_hook("notepad", {"prompt": SECRET})
    assert proc.returncode == 2 and json.loads(proc.stdout)["decision"] == "block"
    assert SECRET.encode() not in proc.stdout + proc.stderr


def _raise(*_: Any, **__: Any) -> Any:
    raise RuntimeError(f"engine exploded near {SECRET}")


@pytest.mark.parametrize("host,event", rows())
def test_an_exception_inside_the_engine_fails_closed(monkeypatch, inprocess, host, event):
    monkeypatch.setattr(engine, "decide", _raise)
    monkeypatch.setattr(engine, "resolve_action", _raise)
    monkeypatch.setattr(_paths, "sensitive", _raise)
    payload, flag = _event(host, event)
    status, streams = inprocess(host, payload, event=flag)
    assert status == expected_status(host, event, True)
    out = streams.output()
    check = EVENTS[host][event][2]
    if check is not None:
        assert check(out), out
    assert SECRET not in (streams.stdout.getvalue() + streams.stderr.getvalue()).decode()
    # stderr is text: Windows ends its line with \r\n, as Python's own stderr does there.
    # The answer on stdout goes out as bytes and is exact everywhere.
    line = f"guardtrellis: error internal_error; failing closed{os.linesep}"
    assert streams.stderr.getvalue() == line.encode()


@pytest.mark.parametrize("host,event", rows())
def test_the_answer_stays_exact_where_text_streams_end_lines_with_crlf(
    monkeypatch, isolate, host, event
):
    """Windows' sys.stdout and sys.stderr turn \\n into \\r\\n. The hook's answer is a
    protocol message a host parses, so it goes out as the same bytes everywhere; only the
    human-readable stderr line takes the platform's line ending."""
    monkeypatch.setattr(engine, "decide", _raise)
    monkeypatch.setattr(engine, "resolve_action", _raise)
    monkeypatch.setattr(_paths, "sensitive", _raise)
    payload, flag = _event(host, event)
    streams = Streams(json.dumps(payload).encode())
    for name in ("stdin", "stdout", "stderr"):
        wrapper = io.TextIOWrapper(
            getattr(streams, name), encoding="utf-8", newline="\r\n", write_through=True
        )
        monkeypatch.setattr(sys, name, wrapper)
    assert cli.main(hook_args(host, flag)) == expected_status(host, event, True)
    answer = streams.stdout.getvalue()
    assert b"\r" not in answer and answer.count(b"\n") <= 1
    assert streams.stderr.getvalue() == b"guardtrellis: error internal_error; failing closed\r\n"


def _scan_error(text: str, **kwargs: Any) -> Decision:
    del text
    return Decision(
        action=DecisionAction.BLOCK,
        wanted=DecisionAction.BLOCK,
        policy="agent-default",
        kind="tool_output",
        classes=(("scan_error", 1),),
        host=kwargs.get("host"),
        event=kwargs.get("event"),
    )


@pytest.mark.parametrize("host,event", rows())
def test_an_engine_scan_error_is_a_decision_that_blocks(monkeypatch, inprocess, host, event):
    monkeypatch.setattr(engine, "decide", _scan_error)
    payload, flag = _event(host, event)
    status, streams = inprocess(host, payload, event=flag)
    out = streams.output()
    check = EVENTS[host][event][2]
    if (host, event) == ("cursor", "preToolUse"):
        # No content is supplied to this path-only hook.
        assert status == 0 and out == {"permission": "allow"}
        return
    if event == "PreToolUse:Read":
        # Decided by path rules alone: the engine's content scan is not consulted.
        assert status == 0 and out == {}
        return
    assert status == 0
    if check is not None:
        assert check(out), out
    assert SECRET not in streams.stdout.getvalue().decode()


@pytest.mark.parametrize("host,event", rows())
def test_the_internal_deadline_answers_with_the_hosts_block(env, tmp_path, host, event):
    payload, flag = _event(host, event)
    script = (
        "import sys, time\n"
        "from guardtrellis import engine\n"
        "from guardtrellis.cli import hook\n"
        "hook.DEADLINE_SECONDS = 0.5\n"
        "def slow(*a, **k):\n"
        "    time.sleep(60)\n"
        "engine.decide = slow\n"
        "engine.resolve_action = slow\n"
        "from guardtrellis.hooks import _paths\n"
        "_paths.sensitive = slow\n"
        "sys.exit(hook.main(sys.argv[1:]))\n"
    )
    argv = [host, "--protocol", "1", *(["--event", flag] if flag else [])]
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", script, *argv],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    assert time.monotonic() - started < 30
    assert proc.returncode == expected_status(host, event, True) and b"timeout" in proc.stderr
    out = json.loads(proc.stdout)
    check = EVENTS[host][event][2]
    if check is not None:
        assert check(out), out


def test_nothing_heavy_is_imported_before_the_event_is_parsed(env, tmp_path):
    # Review 1 (N2): checked when the hook answers, before the audit (which may load the
    # policies once WS1.7 is merged) runs. An event that is not JSON is a scan error the
    # policy decides (int fix 3, C), so the policies and config are read for it; the
    # engine still is not loaded to fail it closed.
    script = (
        "import sys\n"
        "from guardtrellis.cli import hook\n"
        "heavy = ('guardtrellis.engine', 'guardtrellis.detectors', 'guardtrellis.scanners')\n"
        "seen = []\n"
        "real = hook._Run.audit\n"
        "def audit(self, *a, **k):\n"
        "    seen.append([m for m in heavy if m in sys.modules])\n"
        "    return real(self, *a, **k)\n"
        "hook._Run.audit = audit\n"
        "hook.main(['claude-code', '--protocol', '1', '--event', 'PreToolUse'])\n"
        "sys.stderr.write(repr(seen))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        input=b"{not json",
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    assert proc.stderr.endswith(b"[[]]"), proc.stderr
