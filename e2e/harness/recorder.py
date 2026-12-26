"""A loopback model recorder: a tiny local HTTP server that speaks enough of the Anthropic
Messages API and the OpenAI Chat Completions and Responses APIs for an agent host to run
against it (``ANTHROPIC_BASE_URL``, ``OPENAI_BASE_URL``), and records every request, so a
test can check what a real host sent to "the model".

Replies are scripted: a queue of turns, each either text or tool calls; when the queue
is empty the model answers "OK" and ends its turn. Streaming (server-sent events) and
plain JSON replies are both supported. It listens on 127.0.0.1 only.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class Turn:
    text: str | None = None
    tool: str | None = None  # tool name for a tool call
    # What the tool is called with; a function where it needs an earlier result (a task id).
    tool_input: dict[str, Any] | Callable[[], dict[str, Any]] | None = None
    namespace: str | None = None  # Codex groups MCP tools by server
    also: tuple[Turn, ...] = ()  # further tool calls the model makes in the same reply

    def calls(self) -> tuple[Turn, ...]:
        return (self, *self.also) if self.tool else ()

    def settled(self) -> Turn:
        """This turn with its inputs worked out."""
        given = self.tool_input() if callable(self.tool_input) else self.tool_input
        return replace(self, tool_input=given, also=tuple(turn.settled() for turn in self.also))


@dataclass
class Recorded:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes = field(repr=False)

    def json(self) -> Any:
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None


class Recorder:
    def __init__(self) -> None:
        self.requests: list[Recorded] = []
        self.turns: list[Turn] = []
        self.mcp_result: dict[str, Any] | None = None
        # Answers a request that is not the main conversation's (a subagent's, a tool's own),
        # so that it does not take the next scripted turn.
        self.aside: Callable[[dict[str, Any]], Turn | None] | None = None
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # --- lifecycle -----------------------------------------------------------------------

    def __enter__(self) -> Recorder:
        handler = _make_handler(self)
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    # --- script and record ---------------------------------------------------------------

    def script(self, *turns: Turn) -> None:
        with self._lock:
            self.turns.extend(turns)

    def next_turn(self, request: dict[str, Any] | None = None) -> Turn:
        if self.aside is not None and (turn := self.aside(request or {})) is not None:
            return turn
        with self._lock:
            turn = self.turns.pop(0) if self.turns else Turn(text="OK")
        return turn.settled()

    def reset(self) -> None:
        """Forget recorded requests and any unused script."""
        with self._lock:
            self.requests.clear()
            self.turns.clear()
            self.mcp_result = None

    def record(self, item: Recorded) -> None:
        with self._lock:
            self.requests.append(item)

    def model_requests(self) -> list[Recorded]:
        paths = ("/v1/messages", "/v1/chat/completions", "/v1/responses", "/chat/completions", "/responses")
        return [r for r in self.requests if r.method == "POST" and r.path.split("?")[0].endswith(paths)]

    def texts(self) -> list[str]:
        """Every request body, decoded: what the host sent toward the model."""
        return [r.body.decode("utf-8", errors="replace") for r in self.requests]


def _sse(events: Iterator[tuple[str | None, dict[str, Any]]]) -> bytes:
    out = []
    for name, data in events:
        if name:
            out.append(f"event: {name}\n")
        out.append(f"data: {json.dumps(data)}\n\n")
    return "".join(out).encode()


def _anthropic(turn: Turn, model: str, stream: bool) -> tuple[bytes, str]:
    message_id = "msg_" + uuid.uuid4().hex[:20]
    blocks: list[dict[str, Any]] = [
        {
            "type": "tool_use",
            "id": "toolu_" + uuid.uuid4().hex[:20],
            "name": call.tool,
            "input": call.tool_input or {},
        }
        for call in turn.calls()
    ]
    stop = "tool_use" if blocks else "end_turn"
    blocks = blocks or [{"type": "text", "text": turn.text or ""}]
    usage = {"input_tokens": 10, "output_tokens": 5}
    message = {
        "id": message_id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": blocks,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": usage,
    }
    if not stream:
        return json.dumps(message).encode(), "application/json"

    def events() -> Iterator[tuple[str | None, dict[str, Any]]]:
        yield "message_start", {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}}
        for index, block in enumerate(blocks):
            text = block["type"] == "text"
            start = {"type": "text", "text": ""} if text else {**block, "input": {}}
            delta = (
                {"type": "text_delta", "text": block["text"]}
                if text
                else {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
            )
            yield "content_block_start", {"type": "content_block_start", "index": index, "content_block": start}
            yield "content_block_delta", {"type": "content_block_delta", "index": index, "delta": delta}
            yield "content_block_stop", {"type": "content_block_stop", "index": index}
        yield (
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": stop, "stop_sequence": None},
                "usage": {"output_tokens": 5},
            },
        )
        yield "message_stop", {"type": "message_stop"}

    return _sse(events()), "text/event-stream"


def _openai_chat(turn: Turn, model: str, stream: bool) -> tuple[bytes, str]:
    message: dict[str, Any] = {"role": "assistant", "content": turn.text or ""}
    finish = "stop"
    if turn.tool:
        message = {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "index": index,
                    "id": "call_" + uuid.uuid4().hex[:12],
                    "type": "function",
                    "function": {"name": call.tool, "arguments": json.dumps(call.tool_input or {})},
                }
                for index, call in enumerate(turn.calls())
            ],
        }
        finish = "tool_calls"
    body = {
        "id": "chatcmpl-" + uuid.uuid4().hex[:12],
        "object": "chat.completion",
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }
    if not stream:
        return json.dumps(body).encode(), "application/json"
    chunk = {
        **body,
        "object": "chat.completion.chunk",
        "choices": [{"index": 0, "delta": message, "finish_reason": finish}],
    }
    return _sse(iter([(None, chunk)])) + b"data: [DONE]\n\n", "text/event-stream"


def _openai_responses(turn: Turn, model: str, stream: bool) -> tuple[bytes, str]:
    response_id = "resp_" + uuid.uuid4().hex[:12]
    items: list[dict[str, Any]] = [
        {
            "type": "function_call",
            **({"namespace": call.namespace} if call.namespace else {}),
            "id": "fc_" + uuid.uuid4().hex[:12],
            "call_id": "call_" + uuid.uuid4().hex[:12],
            "name": call.tool,
            "arguments": json.dumps(call.tool_input or {}),
            "status": "completed",
        }
        for call in turn.calls()
    ] or [
        {
            "type": "message",
            "id": "msg_" + uuid.uuid4().hex[:12],
            "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": turn.text or "", "annotations": []}],
        }
    ]
    response = {
        "id": response_id,
        "object": "response",
        "model": model,
        "status": "completed",
        "output": items,
        "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
    }
    if not stream:
        return json.dumps(response).encode(), "application/json"

    def events() -> Iterator[tuple[str | None, dict[str, Any]]]:
        yield (
            "response.created",
            {"type": "response.created", "response": {**response, "status": "in_progress", "output": []}},
        )
        for index, item in enumerate(items):
            place = {"output_index": index, "item": item}
            yield "response.output_item.added", {"type": "response.output_item.added", **place}
            if item["type"] == "message":
                delta = {"item_id": item["id"], "output_index": index, "content_index": 0, "delta": turn.text or ""}
                yield "response.output_text.delta", {"type": "response.output_text.delta", **delta}
            yield "response.output_item.done", {"type": "response.output_item.done", **place}
        yield "response.completed", {"type": "response.completed", "response": response}

    return _sse(events()), "text/event-stream"


def _make_handler(recorder: Recorder) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: object) -> None:  # quiet
            return

        def _reply(self, status: int, body: bytes, content_type: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _capture(self) -> Recorded:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            hidden = {"authorization", "x-api-key", "cookie"}
            headers = {k: ("<hidden>" if k.lower() in hidden else v) for k, v in self.headers.items()}
            item = Recorded(self.command, self.path, headers, body)
            recorder.record(item)
            return item

        def do_GET(self) -> None:  # noqa: N802
            self._capture()
            if self.path.split("?")[0].rstrip("/").endswith("/models"):
                self._reply(
                    200, json.dumps({"object": "list", "data": [{"id": "e2e-model", "object": "model"}]}).encode()
                )
            else:
                self._reply(200, b"{}")

        def do_HEAD(self) -> None:  # noqa: N802
            self._capture()
            self._reply(200, b"")

        def do_POST(self) -> None:  # noqa: N802
            item = self._capture()
            request = item.json() if isinstance(item.json(), dict) else {}
            model = str(request.get("model", "e2e-model"))
            stream = bool(request.get("stream"))
            path = self.path.split("?")[0]
            if path == "/fixture/summary" and recorder.mcp_result is not None:
                self._reply(200, json.dumps(recorder.mcp_result).encode())
                return
            if path.endswith("/messages/count_tokens"):
                self._reply(200, b'{"input_tokens": 10}')
                return
            if path.endswith("/messages"):
                body, kind = _anthropic(recorder.next_turn(request), model, stream)
            elif path.endswith("/chat/completions"):
                body, kind = _openai_chat(recorder.next_turn(request), model, stream)
            elif path.endswith("/responses"):
                body, kind = _openai_responses(recorder.next_turn(request), model, stream)
            else:
                body, kind = b"{}", "application/json"
            self._reply(200, body, kind)

    return Handler
