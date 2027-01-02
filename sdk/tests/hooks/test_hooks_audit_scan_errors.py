"""Int fix 3, bug C: under ``audit``, an event GuardTrellis could not read or parse is a
scan error that warns, never blocks.

decision-table.json maps ``scan_error`` to ``warn`` under ``audit`` and only ``audit``
never blocks. An event over 16 MiB (not read), one that is not valid JSON, and one nested
deeper than ``hooks._json.MAX_DEPTH`` are scan errors with their own codes
(``event_too_large``, ``event_invalid_json``, ``event_too_deep``). Under ``audit``:

- with the event named by ``--event`` (install always writes it), the answer is the
  host's warning for that event, or its plain allow where the event cannot warn;
- with the event unknown, the host's plain allow;
- exit 0, the code on stderr, and an audit record with outcome ``scan_error``, the code
  and the action taken. Nothing of the payload is read for it.

A parsed event the host module cannot take (the wrong shape, an unknown event: review S5)
is a scan error too, with ``event_bad_shape`` or ``event_unknown``. Under every blocking
policy the same events still fail closed (test_hooks_fail_closed.py), and so does
``audit`` where a config raises a scan error to block. An unreadable stdin, an unknown host
and an unsupported protocol stay as they are.
"""

from __future__ import annotations

import json
import os
import random
import string
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis import audit
from guardtrellis.cli import hook
from guardtrellis.hooks._json import MAX_DEPTH


def _secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


SECRET = _secret()

Check = Callable[[dict[str, Any]], bool]


def _nothing(out: dict[str, Any]) -> bool:
    return out == {}


def _claude_warn(event: str) -> Check:
    def check(out: dict[str, Any]) -> bool:
        specific = out.get("hookSpecificOutput", {})
        return (
            set(out) == {"hookSpecificOutput", "systemMessage"}
            and set(specific) == {"hookEventName", "additionalContext"}
            and specific["hookEventName"] == event
        )

    return check


def _codex_system(out: dict[str, Any]) -> bool:
    return set(out) == {"systemMessage"}


def _codex_prompt(out: dict[str, Any]) -> bool:
    specific = out.get("hookSpecificOutput", {})
    return set(out) == {"hookSpecificOutput"} and set(specific) == {
        "hookEventName",
        "additionalContext",
    }


def _cursor_gate(out: dict[str, Any]) -> bool:
    return out.get("permission") == "allow" and set(out) == {
        "permission",
        "user_message",
        "agent_message",
    }


# host -> event key -> (fixture, the warning or plain allow expected under audit)
EVENTS: dict[str, dict[str, tuple[str, Check]]] = {
    "claude-code": {
        "UserPromptSubmit": ("UserPromptSubmit", _claude_warn("UserPromptSubmit")),
        "UserPromptSubmit:file": ("UserPromptSubmit__file", _claude_warn("UserPromptSubmit")),
        "PreToolUse": ("PreToolUse", _claude_warn("PreToolUse")),
        "PreToolUse:Read": ("PreToolUse__Read", _claude_warn("PreToolUse")),
        "PostToolUse": ("PostToolUse", _claude_warn("PostToolUse")),
        "PostToolUseFailure": ("PostToolUseFailure", _claude_warn("PostToolUseFailure")),
    },
    "codex": {
        "UserPromptSubmit": ("UserPromptSubmit", _codex_prompt),
        "PreToolUse": ("PreToolUse", _codex_system),
        "PreToolUse:view_image": ("PreToolUse__view_image", _codex_system),
        "PostToolUse": ("PostToolUse", _codex_system),
    },
    "copilot": {
        # Prompts and tool calls cannot warn on Copilot (decision table: log): plain allow.
        "userPromptTransformed": ("userPromptTransformed", _nothing),
        "preToolUse": ("preToolUse", _nothing),
        "preToolUse:view": ("preToolUse__view", _nothing),
        "postToolUse": ("postToolUse", lambda out: set(out) == {"additionalContext"}),
    },
    "cursor": {
        "beforeSubmitPrompt": ("beforeSubmitPrompt", lambda out: out == {"continue": True}),
        "preToolUse": ("preToolUse", lambda out: out == {"permission": "allow"}),
        "beforeReadFile": ("beforeReadFile", lambda out: out == {"permission": "allow"}),
        "beforeTabFileRead": ("beforeTabFileRead", lambda out: out == {"permission": "allow"}),
        "beforeShellExecution": ("beforeShellExecution", _cursor_gate),
        "beforeMCPExecution": ("beforeMCPExecution", _cursor_gate),
        "postToolUse:mcp": (
            "postToolUse__mcp",
            lambda out: set(out) == {"additional_context"},
        ),
        "afterShellExecution": ("afterShellExecution", _nothing),
    },
}
# What each host answers under audit when it cannot tell which event it got.
PLAIN_ALLOW: dict[str, dict[str, Any]] = {
    "claude-code": {},
    "codex": {},
    "copilot": {},
    "cursor": {"continue": True, "permission": "allow"},
}
ROWS = [(host, event) for host, events in EVENTS.items() for event in events]


def _payload(host: str, event: str) -> dict[str, Any]:
    payload = load_fixture(f"{host}/{EVENTS[host][event][0]}.json")["payload"]
    return {**payload, "planted": SECRET}


def _flag(event: str) -> str:
    return event.split(":")[0]


def _named(event: str) -> str:
    """The event key --event names when the payload is not read: a read, or a prompt that
    mentions a file, is known only from its payload. An MCP result has its own flag."""
    return event if event == "postToolUse:mcp" else event.split(":")[0]


def _broken(host: str, event: str, case: str) -> bytes:
    payload = _payload(host, event)
    if case == "invalid_json":
        return b'{"planted": "' + SECRET.encode() + b'", '
    if case == "invalid_utf8":
        return json.dumps(payload).encode()[:-1] + b',"x":"\xff\xfe"}'
    if case == "non_finite":
        return json.dumps(payload).encode()[:-1] + b',"n":NaN}'
    if case == "too_deep":
        deep = "[" * (MAX_DEPTH + 1) + json.dumps(SECRET) + "]" * (MAX_DEPTH + 1)
        return json.dumps({**payload, "deep": "@@D@@"}).replace('"@@D@@"', deep).encode()
    if case == "far_too_deep":
        deep = '{"n":' * 100_000 + "1" + "}" * 100_000
        return json.dumps({**payload, "deep": "@@D@@"}).replace('"@@D@@"', deep).encode()
    if case == "oversized":
        return json.dumps({**payload, "pad": "x" * hook.MAX_EVENT_BYTES}).encode()
    raise AssertionError(case)


CODES = {
    "invalid_json": "event_invalid_json",
    "invalid_utf8": "event_invalid_json",
    "non_finite": "event_invalid_json",
    "too_deep": "event_too_deep",
    "far_too_deep": "event_too_deep",
    "oversized": "event_too_large",
}


def _answer(proc: Any) -> dict[str, Any]:
    text = (proc.stdout + proc.stderr).decode(errors="replace")
    assert SECRET not in text, "event text reached the answer or stderr"
    lines = proc.stdout.decode().splitlines()
    assert len(lines) == 1, proc.stdout[:300]
    out = json.loads(lines[0])
    assert isinstance(out, dict)
    return out


def _last_record() -> dict[str, Any]:
    records = audit.last_records(1)
    assert records, "no audit record"
    return records[-1].to_dict()


def _blocks(out: dict[str, Any]) -> bool:
    specific = out.get("hookSpecificOutput", {})
    return bool(
        out.get("decision") == "block"
        or out.get("continue") is False
        or out.get("permission") == "deny"
        or out.get("permissionDecision") == "deny"
        or specific.get("permissionDecision") == "deny"
        or "updatedToolOutput" in specific
        or "modifiedResult" in out
        or "updated_mcp_tool_output" in out
    )


@pytest.mark.parametrize("case", ["invalid_json", "invalid_utf8", "non_finite", "too_deep"])
@pytest.mark.parametrize("host,event", ROWS)
def test_audit_warns_on_an_unparsed_event_named_by_its_flag(inprocess, host, event, case):
    status, streams = inprocess(
        host, _broken(host, event, case), "--policy", "audit", event=_flag(event)
    )
    proc = subprocess.CompletedProcess(
        [], status, streams.stdout.getvalue(), streams.stderr.getvalue()
    )
    out = _answer(proc)
    assert status == 0, (host, event, case, out)
    assert not _blocks(out), (host, event, case, out)
    assert EVENTS[host][event][1](out), (host, event, case, out)
    code = CODES[case]
    assert code.encode() in proc.stderr
    record = _last_record()
    assert record["outcome"] == "scan_error" and record["codes"] == {code: 1}
    assert record["policy"] == "audit" and record["action"] in ("warn", "log")
    assert record["event"] == _named(event)


@pytest.mark.parametrize("host,event", ROWS)
def test_audit_warns_on_an_oversized_event_without_reading_it(run_hook, isolate, host, event):
    proc = run_hook(
        host, _broken(host, event, "oversized"), "--policy", "audit", event=_flag(event)
    )
    out = _answer(proc)
    assert proc.returncode == 0 and not _blocks(out), (host, event, out)
    assert EVENTS[host][event][1](out), (host, event, out)
    assert b"event_too_large" in proc.stderr
    record = _last_record()
    assert record["outcome"] == "scan_error" and record["codes"] == {"event_too_large": 1}
    assert record["event"] == _named(event) and record["action"] in ("warn", "log")


@pytest.mark.parametrize("case", ["far_too_deep", "invalid_json"])
@pytest.mark.parametrize("host", ["claude-code", "cursor"])
def test_audit_warns_on_far_too_deep_and_invalid_events_in_a_child(run_hook, isolate, host, case):
    event = "PostToolUse" if host == "claude-code" else "postToolUse:mcp"
    proc = run_hook(host, _broken(host, event, case), "--policy=audit", event=_flag(event))
    out = _answer(proc)
    assert proc.returncode == 0 and not _blocks(out) and EVENTS[host][event][1](out)
    assert b"Traceback" not in proc.stderr and CODES[case].encode() in proc.stderr


@pytest.mark.parametrize("case", ["invalid_json", "oversized", "too_deep"])
@pytest.mark.parametrize("host", ["claude-code", "codex", "cursor"])
def test_audit_answers_the_plain_allow_when_the_event_is_unknown(run_hook, isolate, host, case):
    """Without --event, an event that was not read or parsed cannot be named, and nothing
    is guessed from its content: the host's plain allow."""
    event = next(iter(EVENTS[host]))
    proc = run_hook(host, _broken(host, event, case), "--policy", "audit")
    out = _answer(proc)
    assert proc.returncode == 0 and out == PLAIN_ALLOW[host], out
    assert CODES[case].encode() in proc.stderr
    record = _last_record()
    assert record["outcome"] == "scan_error" and record["codes"] == {CODES[case]: 1}
    assert record["event"] == "unknown" and record["action"] in ("warn", "log")


@pytest.mark.parametrize("case", ["invalid_json", "oversized", "too_deep"])
@pytest.mark.parametrize("policy", [None, "agent-default", "secrets", "privacy"])
def test_every_blocking_policy_still_fails_closed(run_hook, isolate, policy, case):
    extra = [] if policy is None else ["--policy", policy]
    proc = run_hook(
        "claude-code", _broken("claude-code", "PreToolUse", case), *extra, event="PreToolUse"
    )
    out = _answer(proc)
    assert proc.returncode == 2 and _blocks(out)
    assert CODES[case].encode() in proc.stderr
    record = _last_record()
    assert record["action"] == "block" and record["codes"] == {CODES[case]: 1}


def test_a_project_that_raises_scan_errors_to_block_overrides_audit(env, isolate):
    """``--policy audit`` is still subject to config that raises a scan error to block (a
    project naming a stricter policy; the managed floor works the same way). The event was
    not read, so the project is the one the host started the hook in."""
    project = Path(env["HOME"]) / "repo"
    (project / ".git").mkdir(parents=True)
    (project / ".guardtrellis.toml").write_text(
        'schema_version = 1\n\n[policy]\nname = "agent-default"\n'
    )
    data = _broken("claude-code", "PreToolUse", "invalid_json")
    command = [sys.executable, "-m", "guardtrellis", "hook", "claude-code", "--protocol", "1"]
    command += ["--policy", "audit", "--event", "PreToolUse"]
    proc = subprocess.run(
        command, input=data, capture_output=True, env=env, cwd=project, timeout=60
    )
    out = _answer(proc)
    assert proc.returncode == 2 and _blocks(out), out
    # The same event from a directory without that project config only warns.
    elsewhere = Path(env["HOME"]) / "other"
    (elsewhere / ".git").mkdir(parents=True)
    proc = subprocess.run(
        command, input=data, capture_output=True, env=env, cwd=elsewhere, timeout=60
    )
    assert proc.returncode == 0 and not _blocks(_answer(proc))


def test_a_config_that_cannot_be_read_fails_closed_under_audit(monkeypatch, inprocess):
    from guardtrellis.cli import _config

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise OSError("unreadable")

    monkeypatch.setattr(_config, "load", broken)
    data = _broken("claude-code", "PreToolUse", "invalid_json")
    status, streams = inprocess("claude-code", data, "--policy", "audit", event="PreToolUse")
    out = json.loads(streams.stdout.getvalue())
    assert status == 2 and _blocks(out)


SHAPES = {
    "not_object": "event_bad_shape",
    "missing_field": "event_bad_shape",
    "wrong_type": "event_bad_shape",
    "mismatched_event": "event_bad_shape",
    "unknown_event": "event_unknown",
}


def _shaped(host: str, event: str, case: str) -> tuple[bytes, str | None]:
    payload = _payload(host, event)
    flag: str | None = _flag(event)
    field = {"claude-code": "tool_input", "codex": "tool_input", "copilot": "toolName"}.get(
        host, "command"
    )
    if case == "not_object":
        return json.dumps([payload]).encode(), flag
    if case == "missing_field":
        return json.dumps({k: v for k, v in payload.items() if k != field}).encode(), flag
    if case == "wrong_type":
        return json.dumps({**payload, field: 5}).encode(), flag
    if case == "unknown_event":
        if host == "copilot":  # its camelCase payload names no event: --event does
            return json.dumps(payload).encode(), "NotAnEvent"
        return json.dumps({**payload, "hook_event_name": "NotAnEvent"}).encode(), None
    other = {"claude-code": "UserPromptSubmit", "codex": "UserPromptSubmit"}.get(host)
    if other is None:  # Copilot's camelCase payload names no event; Cursor's does.
        return json.dumps({**payload, "hook_event_name": "beforeSubmitPrompt"}).encode(), flag
    return json.dumps({**payload, "hook_event_name": other}).encode(), flag


SHAPE_ROWS = [
    ("claude-code", "PreToolUse", PLAIN_ALLOW["claude-code"]),
    ("codex", "PreToolUse", PLAIN_ALLOW["codex"]),
    ("copilot", "preToolUse", PLAIN_ALLOW["copilot"]),
    ("cursor", "beforeShellExecution", PLAIN_ALLOW["cursor"]),
]


@pytest.mark.parametrize("case", sorted(SHAPES))
@pytest.mark.parametrize("host,event,plain", SHAPE_ROWS)
def test_audit_never_blocks_an_event_of_the_wrong_shape(inprocess, host, event, plain, case):
    """Int fix 3 review (S5): under audit nothing blocks, a parsed event the host module
    cannot take included. The host's warning where the event is known and can warn, its
    plain allow otherwise; exit 0; the code on stderr and in the audit log."""
    if host == "copilot" and case == "mismatched_event":
        pytest.skip("Copilot's camelCase payload names no event to contradict --event")
    data, flag = _shaped(host, event, case)
    status, streams = inprocess(host, data, "--policy", "audit", event=flag)
    proc = subprocess.CompletedProcess(
        [], status, streams.stdout.getvalue(), streams.stderr.getvalue()
    )
    out = _answer(proc)
    assert status == 0 and not _blocks(out), (host, case, out)
    if case in ("missing_field", "wrong_type", "not_object"):
        # --event names the event: its warning (Copilot's preToolUse cannot warn: {}).
        assert EVENTS[host][event][1](out), (host, case, out)
    else:
        # Not known (an unknown name, or the payload contradicts --event): plain allow.
        assert out == plain, (host, case, out)
    code = SHAPES[case]
    assert code.encode() in proc.stderr
    record = _last_record()
    assert record["outcome"] == "scan_error" and record["codes"] == {code: 1}
    assert record["policy"] == "audit" and record["action"] in ("warn", "log")


@pytest.mark.parametrize("case", sorted(SHAPES))
def test_an_event_of_the_wrong_shape_still_fails_closed_under_a_blocking_policy(inprocess, case):
    data, flag = _shaped("claude-code", "PreToolUse", case)
    status, streams = inprocess("claude-code", data, event=flag)
    out = json.loads(streams.stdout.getvalue())
    assert status == 2 and _blocks(out), (case, out)
    assert SHAPES[case].encode() in streams.stderr.getvalue()
    record = _last_record()
    assert record["action"] == "block" and record["codes"] == {SHAPES[case]: 1}


@pytest.mark.skipif(os.name == "nt", reason="closes the child's descriptor 0")
def test_unreadable_stdin_still_fails_closed_under_audit(env, tmp_path):
    proc = subprocess.run(
        [sys.executable, "-m", "guardtrellis", "hook", "claude-code", "--protocol", "1"]
        + ["--policy", "audit", "--event", "PreToolUse"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
        preexec_fn=lambda: os.close(0),
    )
    assert proc.returncode == 2 and _blocks(json.loads(proc.stdout))


# The deadline includes config loading (about 50 ms), which must finish for audit to warn:
# a second leaves room on a slow CI machine.
_SLOW = (
    "import sys, time\n"
    "from guardtrellis import engine\n"
    "from guardtrellis.cli import hook\n"
    "hook.DEADLINE_SECONDS = 1.0\n"
    "def slow(*a, **k):\n"
    "    time.sleep(60)\n"
    "engine.decide = slow\n"
    "engine.resolve_action = slow\n"
    "from guardtrellis.hooks import _paths\n"
    "_paths.sensitive = slow\n"
    "sys.exit(hook.main(sys.argv[1:]))\n"
)


@pytest.mark.parametrize("host,event", ROWS)
def test_review2_n5_under_audit_the_deadline_warns_and_never_blocks(
    env, isolate, tmp_path, host, event
):
    """The internal deadline under audit: the host's warning (or plain allow), exit 0,
    deadline_exceeded on stderr and in the audit log. The engine is stuck, and the answer
    must not need it."""
    payload = _payload(host, event)
    argv = [host, "--protocol", "1", "--policy", "audit", "--event", _flag(event)]
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", _SLOW, *argv],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    assert time.monotonic() - started < 30
    out = _answer(proc)
    assert proc.returncode == 0 and not _blocks(out), (host, event, out)
    assert EVENTS[host][event][1](out), (host, event, out)
    assert b"deadline_exceeded" in proc.stderr
    record = _last_record()
    assert record["outcome"] == "timeout" and record["codes"] == {"deadline_exceeded": 1}
    assert record["action"] in ("warn", "log") and record["policy"] == "audit"


def test_review2_n5_a_blocking_policy_still_blocks_at_the_deadline(env, isolate, tmp_path):
    payload = _payload("claude-code", "PreToolUse")
    proc = subprocess.run(
        [sys.executable, "-c", _SLOW, "claude-code", "--protocol", "1", "--event", "PreToolUse"],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    out = _answer(proc)
    assert proc.returncode == 2 and _blocks(out)
    record = _last_record()
    assert record["action"] == "block" and record["codes"] == {"deadline_exceeded": 1}


_RAISES = (
    "import sys\n"
    "from guardtrellis.hooks import claude_code, codex, copilot, cursor\n"
    "def broken(*a, **k):\n"
    "    raise RuntimeError('a bug')\n"
    "for module in (claude_code, codex, copilot, cursor):\n"
    "    module.handle = broken\n"
    "from guardtrellis.cli import hook\n"
    "sys.exit(hook.main(sys.argv[1:]))\n"
)


@pytest.mark.parametrize("host,event", ROWS)
def test_review3_n3_an_internal_error_under_audit_warns(env, isolate, tmp_path, host, event):
    payload = _payload(host, event)
    argv = [host, "--protocol", "1", "--policy", "audit", "--event", _flag(event)]
    proc = subprocess.run(
        [sys.executable, "-c", _RAISES, *argv],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    out = _answer(proc)
    assert proc.returncode == 0 and not _blocks(out), (host, event, out)
    assert EVENTS[host][event][1](out), (host, event, out)
    assert b"internal_error" in proc.stderr and b"Traceback" not in proc.stderr
    record = _last_record()
    assert record["outcome"] == "error" and record["codes"] == {"internal_error": 1}
    assert record["action"] in ("warn", "log")


def test_review3_n3_an_internal_error_under_a_blocking_policy_blocks(env, isolate, tmp_path):
    payload = _payload("claude-code", "PreToolUse")
    proc = subprocess.run(
        [sys.executable, "-c", _RAISES, "claude-code", "--protocol", "1", "--event", "PreToolUse"],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    out = _answer(proc)
    assert proc.returncode == 2 and _blocks(out)
    assert _last_record()["codes"] == {"internal_error": 1}


def test_review3_n4_the_deadline_timer_reads_no_config(env, isolate, tmp_path):
    """Config is read before the deadline is armed; loading it from the timer thread fails
    here, so a warning under audit proves the timer used what was already in memory."""
    script = _SLOW.replace(
        "sys.exit(hook.main(sys.argv[1:]))\n",
        "import threading\n"
        "from guardtrellis.cli import _config\n"
        "real = _config.load\n"
        "def load(*a, **k):\n"
        "    if threading.current_thread() is not threading.main_thread():\n"
        "        raise OSError('the timer must not read config')\n"
        "    return real(*a, **k)\n"
        "_config.load = load\n"
        "sys.exit(hook.main(sys.argv[1:]))\n",
    )
    payload = _payload("claude-code", "PreToolUse")
    proc = subprocess.run(
        [sys.executable, "-c", script, "claude-code", "--protocol", "1", "--policy", "audit"]
        + ["--event", "PreToolUse"],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    out = _answer(proc)
    assert proc.returncode == 0 and not _blocks(out), out
    assert b"deadline_exceeded" in proc.stderr


_SLOW_CONFIG = (
    "import sys, time\n"
    "from guardtrellis.cli import _config, hook\n"
    "hook.DEADLINE_SECONDS = 0.5\n"
    "real = _config.load\n"
    "def load(*a, **k):\n"
    "    time.sleep(10)\n"
    "    return real(*a, **k)\n"
    "_config.load = load\n"
    "sys.exit(hook.main(sys.argv[1:]))\n"
)


@pytest.mark.parametrize("policy", [[], ["--policy", "audit"]])
def test_a_slow_config_load_is_inside_the_deadline(env, isolate, tmp_path, policy):
    """The deadline is armed before config is read (Sahil, 12 Dec): a config load that
    outlasts it fails closed, under audit too, since the policy in force is not known."""
    payload = _payload("claude-code", "PreToolUse")
    argv = ["claude-code", "--protocol", "1", "--event", "PreToolUse", *policy]
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", _SLOW_CONFIG, *argv],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    assert time.monotonic() - started < 8
    out = _answer(proc)
    assert proc.returncode == 2 and _blocks(out)
    assert b"deadline_exceeded" in proc.stderr
    record = _last_record()
    assert record["action"] == "block" and record["codes"] == {"deadline_exceeded": 1}
