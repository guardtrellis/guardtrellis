"""The loopback recorder speaks enough Anthropic and OpenAI API to drive a host, and
records every request. Exercised with urllib, no host needed."""

from __future__ import annotations

import json
import urllib.request

from harness.recorder import Recorder, Turn


def _post(url: str, body: dict) -> tuple[str, bytes]:
    request = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as response:  # fs-ok: an HTTP request, not a file
        return response.headers.get("Content-Type", ""), response.read()


def _events(raw: bytes) -> list[dict]:
    return [json.loads(line[6:]) for line in raw.decode().splitlines() if line.startswith("data: {")]


def test_anthropic_text_and_tool_turns_streamed_and_plain() -> None:
    with Recorder() as rec:
        rec.script(Turn(tool="Read", tool_input={"file_path": "/x"}))
        kind, raw = _post(
            rec.url + "/v1/messages?beta=true",
            {"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert kind == "text/event-stream"
        events = _events(raw)
        assert events[0]["type"] == "message_start" and events[-1]["type"] == "message_stop"
        start = next(e for e in events if e["type"] == "content_block_start")
        assert start["content_block"]["type"] == "tool_use" and start["content_block"]["name"] == "Read"
        delta = next(e for e in events if e["type"] == "content_block_delta")
        assert json.loads(delta["delta"]["partial_json"]) == {"file_path": "/x"}
        kind, raw = _post(rec.url + "/v1/messages", {"model": "m", "messages": []})
        message = json.loads(raw)
        assert message["content"] == [{"type": "text", "text": "OK"}] and message["stop_reason"] == "end_turn"
        assert [r.path for r in rec.model_requests()] == ["/v1/messages?beta=true", "/v1/messages"]
        assert "hi" in rec.texts()[0]


def test_openai_chat_and_responses() -> None:
    with Recorder() as rec:
        rec.script(Turn(tool="shell", tool_input={"command": ["ls"]}), Turn(text="done"))
        _, raw = _post(rec.url + "/v1/chat/completions", {"model": "m", "messages": []})
        call = json.loads(raw)["choices"][0]["message"]["tool_calls"][0]
        assert call["function"]["name"] == "shell" and json.loads(call["function"]["arguments"]) == {"command": ["ls"]}
        kind, raw = _post(rec.url + "/v1/responses", {"model": "m", "stream": True, "input": "x"})
        events = _events(raw)
        assert events[-1]["type"] == "response.completed"
        assert events[-1]["response"]["output"][0]["content"][0]["text"] == "done"


def test_credentials_are_not_recorded() -> None:
    with Recorder() as rec:
        request = urllib.request.Request(rec.url + "/v1/models", headers={"x-api-key": "e2e-loopback-key"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=10) as response:  # fs-ok: an HTTP request, not a file
            assert json.loads(response.read())["data"]
        assert rec.requests[0].headers.get("X-Api-Key", rec.requests[0].headers.get("x-api-key")) == "<hidden>"
