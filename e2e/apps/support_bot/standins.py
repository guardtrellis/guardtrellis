"""Recording stand-ins for the support chatbot's model and order service: loopback HTTP
servers that keep the bytes of every request they receive, so a test asserts on what really
left the app. Nothing here checks or hides anything."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class Reply:
    """What a stand-in answers. ``wait`` holds the rest of the body, after its first piece,
    until the test sets it; ``drop`` closes the connection without an answer."""

    pieces: list[bytes] = field(default_factory=list, repr=False)
    status: int = 200
    wait: threading.Event | None = None
    drop: bool = False


def says(*deltas: str, wait: threading.Event | None = None) -> Reply:
    """A model answer, streamed in these pieces."""
    return Reply([json.dumps({"delta": delta}).encode() + b"\n" for delta in deltas], wait=wait)


def calls(name: str, arguments: str) -> Reply:
    """A model's proposed tool call; ``arguments`` is JSON text, as model APIs send it."""
    return Reply([json.dumps({"tool": {"name": name, "arguments": arguments}}).encode() + b"\n"])


class StandIn:
    """``answer`` maps a request's body to a Reply. ``received`` holds (path, raw body)."""

    def __init__(self, answer: Callable[[dict[str, Any]], Reply]) -> None:
        self.answer = answer
        self.received: list[tuple[str, bytes]] = []
        self.finished = threading.Event()  # an answer that was held has been sent, or could not be
        self._lock = threading.Lock()
        standin = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                with standin._lock:
                    standin.received.append((self.path, body))
                self._reply(standin.answer(json.loads(body)))

            def _reply(self, reply: Reply) -> None:
                self.close_connection = True
                if reply.drop:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                try:
                    self.send_response(reply.status)
                    self.end_headers()
                    for index, piece in enumerate(reply.pieces):
                        if index == 1 and reply.wait is not None:
                            reply.wait.wait(60)
                        self.wfile.write(piece)
                        self.wfile.flush()
                except OSError:
                    pass  # the app gave up on this answer
                finally:
                    if reply.wait is not None:
                        standin.finished.set()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 128

        self._server = Server(("127.0.0.1", 0), Handler)

    def __enter__(self) -> StandIn:
        threading.Thread(target=self._server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def bodies(self) -> list[dict[str, Any]]:
        with self._lock:
            return [json.loads(body) for _, body in self.received]

    def texts(self) -> list[str]:
        """Everything received, as text: the paths, and the bodies as they came."""
        with self._lock:
            return [part for path, body in self.received for part in (path, body.decode("utf-8", "replace"))]
