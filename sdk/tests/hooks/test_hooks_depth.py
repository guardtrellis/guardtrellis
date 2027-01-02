"""Int fix 3, bug D: how deep an event may nest is one documented constant, not an accident
of the recursion limit.

``hooks._json.MAX_DEPTH`` levels of objects and arrays, counting the event itself as one,
always parse, scan and redact. A deeper event is a ``scan_error`` with the code
``event_too_deep``: it fails closed like any scan error (only ``audit`` lets it through,
see test_hooks_audit_scan_errors.py), without a RecursionError, a traceback or a crash,
at the limit + 1 and at 3,000 or 100,000 levels. Nesting inside a JSON string is text and
is scanned as text.
"""

from __future__ import annotations

import json
import random
import string
import sys
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis.detectors import catalogue
from guardtrellis.hooks import _json
from guardtrellis.hooks._json import MAX_DEPTH


def secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def nested(depth: int, inner: str, kind: str) -> str:
    """JSON text ``depth`` levels deep (objects or arrays) around the JSON value ``inner``."""
    if kind == "object":
        return '{"n":' * depth + inner + "}" * depth
    return "[" * depth + inner + "]" * depth


# --- The parser --------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["object", "array"])
def test_the_limit_parses_and_one_more_level_is_too_deep(kind):
    value = _json.loads(nested(MAX_DEPTH, "1", kind))
    assert _json.depth(value) == MAX_DEPTH
    with pytest.raises(_json.JSONTooDeep):
        _json.loads(nested(MAX_DEPTH + 1, "1", kind))


@pytest.mark.parametrize("depth", [3_000, 100_000])
@pytest.mark.parametrize("kind", ["object", "array"])
def test_far_too_deep_is_refused_before_parsing(kind, depth):
    with pytest.raises(_json.JSONTooDeep):
        _json.loads(nested(depth, "1", kind))
    # Refused by the bracket count, not by the parser running out of stack: the same
    # answer with almost no recursion left.
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(len(_frames()) + 60, 100))
    try:
        with pytest.raises(_json.JSONTooDeep):
            _json.loads(nested(depth, "1", kind))
    finally:
        sys.setrecursionlimit(limit)


def _frames() -> list[Any]:
    import inspect

    return inspect.stack(0)


def test_too_deep_wins_over_invalid_and_is_deterministic():
    # Unbalanced and too deep: the depth is what is reported, whatever the parser says.
    with pytest.raises(_json.JSONTooDeep):
        _json.loads("[" * 5_000)
    with pytest.raises(_json.JSONError) as error:
        _json.loads("[" * 10 + "}")
    assert not isinstance(error.value, _json.JSONTooDeep)


@pytest.mark.parametrize(
    "text",
    [
        '{"s": "' + "[" * 5_000 + '"}',
        '{"s": "' + "{" * 5_000 + '"}',
        '["\\"' + "[" * 5_000 + '"]',
        '{"s": "\\\\", "t": "' + "{[" * 3_000 + '"}',
    ],
    ids=["brackets", "braces", "escaped-quote", "escaped-backslash"],
)
def test_brackets_inside_strings_do_not_count(text):
    assert _json.depth(_json.loads(text)) <= 2


def test_event_too_deep_is_a_catalogued_scan_error():
    assert catalogue.finding_class("event_too_deep") == "scan_error"
    assert "event_too_deep" in catalogue.CLASS_BY_CODE


# --- The hook --------------------------------------------------------------------------------


def claude_post(raw_response: str) -> bytes:
    payload = load_fixture("claude-code/PostToolUse.json")["payload"]
    event = {**payload, "tool_name": "mcp__vault__read", "tool_response": "@@R@@"}
    return json.dumps(event).replace('"@@R@@"', raw_response).encode()


def claude_pre(raw_input: str) -> bytes:
    payload = load_fixture("claude-code/PreToolUse.json")["payload"]
    event = {**payload, "tool_name": "mcp__vault__write", "tool_input": "@@I@@"}
    return json.dumps(event).replace('"@@I@@"', raw_input).encode()


def _no_crash(proc: Any) -> None:
    assert b"Traceback" not in proc.stderr and b"RecursionError" not in proc.stderr
    assert len(proc.stdout.splitlines()) == 1


@pytest.mark.parametrize("kind", ["object", "array"])
def test_an_event_at_the_limit_is_scanned_and_redacted(run_hook, kind):
    token = secret()
    # The event is level 1 and tool_response level 2: the innermost object is at MAX_DEPTH.
    inner = json.dumps({"text": token})
    proc = run_hook(
        "claude-code", claude_post(nested(MAX_DEPTH - 2, inner, kind)), event="PostToolUse"
    )
    _no_crash(proc)
    assert proc.returncode == 0, proc.stderr
    assert token.encode() not in proc.stdout
    out = proc.stdout.decode()
    assert "[SECRET]" in out and "withheld" not in out
    assert _json.depth(json.loads(out)) > MAX_DEPTH - 2  # the shape was kept


@pytest.mark.parametrize("depth", [MAX_DEPTH + 1, 3_000, 100_000])
@pytest.mark.parametrize("kind", ["object", "array"])
def test_a_deeper_tool_output_is_withheld_as_event_too_deep(run_hook, kind, depth):
    token = secret()
    inner = json.dumps({"text": token})
    proc = run_hook("claude-code", claude_post(nested(depth - 1, inner, kind)), event="PostToolUse")
    _no_crash(proc)
    assert proc.returncode == 0  # an answer that replaces output exits 0
    assert token.encode() not in proc.stdout and token.encode() not in proc.stderr
    replaced = json.loads(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert "withheld" in json.dumps(replaced)
    assert b"event_too_deep" in proc.stderr


@pytest.mark.parametrize("depth", [MAX_DEPTH + 1, 3_000, 100_000])
def test_a_deeper_tool_call_is_denied_as_event_too_deep(run_hook, depth):
    token = secret()
    proc = run_hook(
        "claude-code", claude_pre(nested(depth - 1, json.dumps(token), "array")), event="PreToolUse"
    )
    _no_crash(proc)
    assert proc.returncode == 2
    out = json.loads(proc.stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert b"event_too_deep" in proc.stderr and token.encode() not in proc.stdout


@pytest.mark.parametrize("host", ["codex", "copilot", "cursor"])
def test_every_host_fails_closed_on_a_deeper_event(run_hook, host):
    names = {"codex": "PreToolUse", "copilot": "preToolUse", "cursor": "beforeMCPExecution"}
    payload = load_fixture(f"{host}/{names[host]}.json")["payload"]
    data = json.dumps({**payload, "deep": "@@D@@"}).replace('"@@D@@"', nested(3_000, "1", "object"))
    proc = run_hook(host, data.encode(), event=names[host])
    _no_crash(proc)
    assert proc.returncode == 2 and b"event_too_deep" in proc.stderr
    out = json.loads(proc.stdout)
    assert (
        out.get("permission") == "deny"
        or out.get("permissionDecision") == "deny"
        or (out.get("hookSpecificOutput", {}).get("permissionDecision") == "deny")
    )


def test_nesting_inside_a_string_is_text_and_is_scanned(run_hook):
    token = secret()
    text = "[" * 3_000 + token + "]" * 3_000
    proc = run_hook(
        "claude-code",
        claude_post(json.dumps({"content": [{"type": "text", "text": text}]})),
        event="PostToolUse",
    )
    _no_crash(proc)
    assert proc.returncode == 0 and token.encode() not in proc.stdout
    replaced = json.loads(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert replaced["content"][0]["text"] == "[" * 3_000 + "[SECRET]" + "]" * 3_000


@pytest.mark.parametrize("depth", [MAX_DEPTH + 1, 3_000, 100_000])
def test_deep_json_in_cursor_tool_output_text_is_scanned_as_text(run_hook, depth):
    token = secret()
    output = '{"content": "' + token + '", "deep": ' + nested(depth, "1", "object") + "}"
    payload = load_fixture("cursor/postToolUse__mcp.json")["payload"]
    proc = run_hook("cursor", {**payload, "tool_output": output}, event="postToolUse")
    _no_crash(proc)
    assert proc.returncode == 0 and token.encode() not in proc.stdout
    replaced = json.loads(proc.stdout)["updated_mcp_tool_output"]
    assert isinstance(replaced, str) and "[SECRET]" in replaced and "withheld" not in replaced
