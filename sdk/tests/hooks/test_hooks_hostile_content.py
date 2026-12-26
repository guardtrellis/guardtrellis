"""Review 1 (B1, S2, S3, S4): content in an event must never turn redaction off.

Each reviewer reproduction is a test here: huge integers, non-finite numbers, deep nesting,
unparseable input on an event named by --event, a Copilot postToolUse that arrives broken
or too slowly, Cursor output whose MCP-ness is unknown, and secrets under a ``base64`` key.
"""

from __future__ import annotations

import base64
import json
import random
import string
import subprocess
import sys
import time
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis.cli import hook


def secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def strict(raw: bytes) -> Any:
    """Parse as the hosts do: standard JSON only (no NaN, no Infinity)."""

    def reject(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token}")

    # Integers as text: Python's digit limit is not the hosts' (they parse with JavaScript).
    return json.loads(raw, parse_constant=reject, parse_int=str)


def claude_post(response: Any, tool: str = "mcp__vault__read") -> dict[str, Any]:
    payload = load_fixture("claude-code/PostToolUse.json")["payload"]
    return {**payload, "tool_name": tool, "tool_response": response}


def cursor_post(output_text: str, tool: str = "MCP:read_file") -> dict[str, Any]:
    payload = load_fixture("cursor/postToolUse__mcp.json")["payload"]
    return {**payload, "tool_name": tool, "tool_output": output_text}


def _raw_payload(payload: dict[str, Any], marker: str, raw: str) -> bytes:
    """``payload`` as JSON with the string ``marker`` replaced by raw JSON text."""
    return json.dumps(payload).replace(json.dumps(marker), raw).encode()


# --- B1: huge integers ------------------------------------------------------------------------


def test_review_b1_a_5000_digit_integer_does_not_stop_claude_code_redaction(run_hook):
    token = secret()
    digits = "9" * 5000
    event = claude_post({"content": [{"type": "text", "text": token}], "structuredContent": "N"})
    proc = run_hook("claude-code", _raw_payload(event, "N", digits), event="PostToolUse")
    assert proc.returncode == 0, proc.stderr
    out = strict(proc.stdout)
    replaced = out["hookSpecificOutput"]["updatedToolOutput"]
    assert token not in proc.stdout.decode()
    assert replaced["content"][0]["text"] == "[SECRET]"
    assert digits in proc.stdout.decode()  # Kept exactly as written.


def test_review_b1_a_5000_digit_integer_does_not_stop_cursor_redaction(run_hook):
    token = secret()
    text = '{"content": "' + token + '", "ttl": ' + "7" * 5000 + "}"
    proc = run_hook("cursor", cursor_post(text), event="postToolUse")
    assert proc.returncode == 0 and token not in proc.stdout.decode()
    assert strict(proc.stdout)["updated_mcp_tool_output"]["content"] == "[SECRET]"


# --- B1: non-finite numbers -------------------------------------------------------------------


@pytest.mark.parametrize("number", ["1e999", "-1e999", "1.5e400"])
def test_review_b1_a_non_finite_number_never_becomes_infinity_in_the_answer(run_hook, number):
    token = secret()
    event = claude_post({"text": token, "ttl": "N"})
    proc = run_hook("claude-code", _raw_payload(event, "N", number), event="PostToolUse")
    assert proc.returncode == 0
    out = strict(proc.stdout)  # Raises on a bare Infinity.
    assert out["hookSpecificOutput"]["updatedToolOutput"]["text"] == "[SECRET]"
    assert number in proc.stdout.decode()
    text = '{"content": "' + token + '", "ttl": ' + number + "}"
    proc = run_hook("cursor", cursor_post(text), event="postToolUse")
    assert strict(proc.stdout)["updated_mcp_tool_output"]["content"] == "[SECRET]"


# --- B1: deep nesting -------------------------------------------------------------------------


@pytest.mark.parametrize("depth", [1200, 3000, 20000])
def test_review_b1_deep_nesting_fails_closed_in_the_hosts_own_shape(run_hook, depth):
    token = secret()
    event = claude_post({"content": [{"type": "text", "text": token}], "deep": "D"})
    proc = run_hook("claude-code", _deep_bytes(event, depth), event="PostToolUse")
    assert proc.returncode == 0, proc.stderr
    out = strict(proc.stdout)
    assert "updatedToolOutput" in out["hookSpecificOutput"]
    assert token not in proc.stdout.decode()
    deep_text = '{"content": "' + token + '", "deep": ' + '{"n":' * depth + "1" + "}" * depth + "}"
    proc = run_hook("cursor", cursor_post(deep_text), event="postToolUse")
    assert proc.returncode == 0
    assert "updated_mcp_tool_output" in strict(proc.stdout)
    assert token not in proc.stdout.decode()


def _deep_bytes(event: dict[str, Any], depth: int) -> bytes:
    return _raw_payload(event, "D", '{"n":' * depth + "1" + "}" * depth)


# --- B1: unparseable input on an event named by --event ---------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        b'{"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_response": {"type": ',
        b'{"hook_event_name": "PostToolUse", "tool_name": "Bash", "x": "\xff"}',
        b"",
    ],
    ids=["truncated", "bad-utf8", "empty"],
)
def test_review_b1_unparseable_post_tool_events_get_a_placeholder_and_exit_0(run_hook, data):
    proc = run_hook("claude-code", data, event="PostToolUse")
    assert proc.returncode == 0, proc.stderr
    replaced = strict(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert "GuardTrellis withheld" in json.dumps(replaced)


def test_review_b1_the_placeholder_keeps_a_built_in_tools_shape_when_the_tool_is_known(run_hook):
    data = b'{"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_response": {"type": '
    proc = run_hook("claude-code", data, event="PostToolUse")
    replaced = strict(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert replaced["type"] == "text" and "GuardTrellis withheld" in replaced["file"]["content"]
    bash = b'{"tool_name": "Bash", "hook_event_name": "PostToolUse", "tool_response": ['
    replaced = strict(run_hook("claude-code", bash, event="PostToolUse").stdout)
    assert set(replaced["hookSpecificOutput"]["updatedToolOutput"]) == {
        "stdout",
        "stderr",
        "interrupted",
        "isImage",
    }


def test_review_b1_an_answer_that_cannot_be_encoded_becomes_the_placeholder(monkeypatch, inprocess):
    from guardtrellis.hooks import _json

    real = _json.dumps
    calls: list[int] = []

    def flaky(value: Any) -> str:
        calls.append(1)
        if len(calls) == 1:
            raise ValueError("cannot encode")
        return real(value)

    monkeypatch.setattr(_json, "dumps", flaky)
    event = claude_post({"text": secret()})
    status, streams = inprocess("claude-code", event, event="PostToolUse")
    out = streams.output()
    assert status == 0 and "GuardTrellis withheld" in json.dumps(out)


# --- S2: Copilot postToolUse named by --event -------------------------------------------------


@pytest.mark.parametrize("data", [b'{"toolName": "bash", "toolResult": {', b"x" * 10])
def test_review_s2_copilot_post_tool_use_broken_payload_is_replaced_with_exit_0(run_hook, data):
    proc = run_hook("copilot", data, event="postToolUse")
    assert proc.returncode == 0
    modified = strict(proc.stdout)["modifiedResult"]
    assert "GuardTrellis withheld" in modified["textResultForLlm"]


def test_review_s2_copilot_post_tool_use_over_16_mib_is_replaced_with_exit_0(run_hook):
    proc = run_hook("copilot", b"{" + b" " * hook.MAX_EVENT_BYTES + b"}", event="postToolUse")
    assert proc.returncode == 0 and "modifiedResult" in strict(proc.stdout)


def test_review_s2_copilot_stdin_too_slow_is_replaced_with_exit_0(env, tmp_path):
    script = (
        "import sys\n"
        "from guardtrellis.cli import hook\n"
        "hook.DEADLINE_SECONDS = 0.5\n"
        "sys.exit(hook.main(sys.argv[1:]))\n"
    )
    argv = ["copilot", "--protocol", "1", "--event", "postToolUse"]
    started = time.monotonic()
    with subprocess.Popen(
        [sys.executable, "-c", script, *argv],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=tmp_path,
    ) as proc:
        assert proc.stdout is not None and proc.stdin is not None
        stdout = proc.stdout.read()  # Returns when the hook exits; stdin is still open.
        proc.wait(timeout=60)
        proc.stdin.close()
    assert time.monotonic() - started < 30
    assert proc.returncode == 0
    assert "modifiedResult" in strict(stdout)


# --- S3: Cursor output is decided as MCP output unless documented otherwise --------------------


@pytest.mark.parametrize("tool", ["read_file", "Shell", "custom_tool"])
def test_review_s3_cursor_output_with_any_tool_name_is_redacted(run_hook, tool):
    token = secret()
    text = json.dumps({"content": token})
    proc = run_hook("cursor", cursor_post(text, tool=tool), event="postToolUse")
    out = strict(proc.stdout)
    assert out["updated_mcp_tool_output"] == {"content": "[SECRET]"}
    assert token not in proc.stdout.decode()


# --- S4: every string is scanned, whatever its key ----------------------------------------------


@pytest.mark.parametrize(
    "response",
    [
        lambda t: {"name": ".env", "base64": f"GITHUB_TOKEN={t}"},
        lambda t: {
            "name": ".env",
            "base64": base64.b64encode(f"GITHUB_TOKEN={t}".encode()).decode(),
        },
        lambda t: {"type": "image", "data": t},
        lambda t: {"type": "image", "file": {"base64": t, "type": "image/png"}},
    ],
    ids=["plain-under-base64", "encoded-under-base64", "image-data", "read-image"],
)
def test_review_s4_strings_under_media_keys_are_scanned(run_hook, response):
    token = secret()
    proc = run_hook("claude-code", claude_post(response(token)), event="PostToolUse")
    out = strict(proc.stdout)
    assert "updatedToolOutput" in out.get("hookSpecificOutput", {}), out
    assert token not in proc.stdout.decode()


# --- Review 2 (S3): screenshots pass; text next to them is still scanned -------------------

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR"


def screenshot(size: int) -> str:
    """Base64 of a PNG-signed blob of ``size`` bytes (random bytes after the header)."""
    body = PNG + random.SystemRandom().randbytes(size - len(PNG))
    return base64.b64encode(body).decode()


def test_review2_s3_a_5_mb_read_screenshot_passes_unredacted(run_hook):
    image = screenshot(5 * 1024 * 1024)
    response = {"type": "image", "file": {"base64": image, "type": "image/png", "originalSize": 1}}
    proc = run_hook("claude-code", claude_post(response, tool="Read"), event="PostToolUse")
    assert proc.returncode == 0 and strict(proc.stdout) == {}


@pytest.mark.parametrize(
    "block",
    [
        lambda data: {
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": data},
        },
        lambda data: {"type": "image", "data": data, "mimeType": "image/png"},
    ],
    ids=["content-block", "mcp-image"],
)
def test_review2_s3_a_secret_beside_a_screenshot_is_still_caught(run_hook, block):
    token = secret()
    image = screenshot(2 * 1024 * 1024)
    content = [{"type": "text", "text": f"key {token}"}, block(image)]
    proc = run_hook("claude-code", claude_post(content), event="PostToolUse")
    out = strict(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert token not in proc.stdout.decode()
    assert out[0]["text"] == "key [SECRET]"
    assert image in proc.stdout.decode()  # The pixels are passed back untouched.


@pytest.mark.parametrize(
    "block",
    [
        lambda t: {
            "type": "image",
            "file": {"base64": base64.b64encode(t.encode()).decode(), "type": "image/png"},
        },
        lambda t: {
            "type": "image",
            "data": base64.b64encode(t.encode()).decode(),
            "mimeType": "image/png",
        },
        lambda t: {"type": "text", "base64": screenshot(64)[:20] + " " + t},
    ],
    ids=["encoded-text-as-read-image", "encoded-text-as-mcp-image", "not-an-image-block"],
)
def test_review2_s3_only_real_image_bytes_are_skipped(run_hook, block):
    token = secret()
    proc = run_hook("claude-code", claude_post(block(token)), event="PostToolUse")
    out = strict(proc.stdout)
    assert "updatedToolOutput" in out.get("hookSpecificOutput", {}), out
    assert token not in proc.stdout.decode()


# --- WS1.4b fuzz finding: nothing unscanned is echoed --------------------------------------


@pytest.mark.parametrize(
    "fixture,key,shape",
    [
        ("copilot/postToolUse.json", "toolResult", ("resultType", "textResultForLlm")),
        (
            "copilot/postToolUse.snake_case.json",
            "tool_result",
            ("result_type", "text_result_for_llm"),
        ),
    ],
)
def test_copilot_never_echoes_an_unscanned_result_type(run_hook, fixture, key, shape):
    token = secret()
    payload = load_fixture(fixture)["payload"]
    payload[key] = {shape[0]: token, shape[1]: f"value {secret()}"}
    proc = run_hook("copilot", payload, event="postToolUse")
    out = strict(proc.stdout)
    assert token not in proc.stdout.decode()
    # Copilot honours modifiedResult only with "success" (WS1.4b review, S3).
    assert out["modifiedResult"]["resultType"] == "success"


def test_fail_closed_shapes_echo_only_known_keys(inprocess, monkeypatch):
    from guardtrellis import engine

    def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError("engine failed")

    monkeypatch.setattr(engine, "decide", broken)
    key = "AKIA" + "QWERTYUIOPASDF7G"
    event = claude_post({key: {"created": 1}, "content": [{"type": "text", "text": "x"}]})
    status, streams = inprocess("claude-code", event, event="PostToolUse")
    text = streams.stdout.getvalue().decode()
    assert status == 0 and key not in text and "GuardTrellis withheld" in text


def test_blocked_shapes_keep_known_keys_only_even_ones_scanned_clean():
    # int-fix 4: a withheld answer carries no key of the original's own, clean or not.
    from guardtrellis.hooks import _base
    from guardtrellis.models import Decision, DecisionAction

    def decide(text: str, **_: Any) -> Decision:
        bad = "AKIA" in text or "scan" in text
        action = DecisionAction.BLOCK if bad else DecisionAction.ALLOW
        classes = (("scan_error", 1),) if bad else ()
        return Decision(action, action, "agent-default", "tool_output", classes=classes)

    ctx = _base.Context("claude-code", "PostToolUse", "agent-default", decide, str)
    value = {"AKIAQWERTYUIOPASDF7G": "scan", "plain_key": "scan", "content": "scan"}
    verdict = _base.check_output(ctx, value)
    assert verdict.action == "block"
    assert set(verdict.replacement) == {"content"}


# --- Int fix 3 review 2: a key glued to its neighbours by invisible characters ----------------


@pytest.mark.parametrize("host", ["claude-code", "cursor"])
def test_a_key_split_and_glued_by_invisible_characters_never_reaches_the_model(run_hook, host):
    """A U+2060 inside the key splits it in the text; a U+200C after it glues it to the next
    word once invisible characters are removed. Redaction removes them, so the key must be
    found as glued, or the model reads it whole."""
    token = secret()
    text = f"x {token[:12]}⁠{token[12:]}‌more y"
    if host == "claude-code":
        proc = run_hook(
            "claude-code",
            claude_post({"content": [{"type": "text", "text": text}]}),
            event="PostToolUse",
        )
    else:
        proc = run_hook("cursor", cursor_post(json.dumps({"content": text})), event="postToolUse")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.decode().replace("\\u2060", "").replace("\\u200c", "")
    assert token not in out and token[12:] not in out
    assert "[SECRET]more" in out
