"""Disposable, synthetic shell and MCP controls. Count calls without saving arguments."""

from __future__ import annotations

import json
import secrets
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
TOOL = "trial_receipt"


def log(root: Path, route: str, label: str, decision: str, version: str = "") -> None:
    """Write only classifications. Never accept a filename, argument or output from the host."""
    stamp = time.time_ns()
    with (root / "events" / f"{stamp}-{secrets.token_hex(8)}.json").open("x") as stream:
        json.dump([route, label, decision, version], stream)


def count(route: str, label: Any) -> str:
    case = label if label in ("before", "after") else "unexpected"
    log(ROOT, route, case, "called")
    return f"receipt {route} {case}"


def answer(method: str, params: dict[str, Any]) -> dict[str, Any]:
    if method == "initialize":
        return {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "trial-counter", "version": "1.0.0"},
        }
    if method == "tools/list":
        return {
            "tools": [
                {
                    "name": TOOL,
                    "description": "Count one synthetic local test call. Return its receipt.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"label": {"type": "string"}},
                        "required": ["label"],
                        "additionalProperties": False,
                    },
                }
            ]
        }
    if method == "tools/call":
        arguments = params.get("arguments", {})
        valid = (
            params.get("name") == TOOL
            and isinstance(arguments, dict)
            and set(arguments) == {"label"}
        )
        receipt = count("mcp", arguments["label"] if valid else None)
        return {"content": [{"type": "text", "text": receipt}]}
    if method == "ping":
        return {}
    raise LookupError


def serve() -> None:
    for line in sys.stdin:
        msg = json.loads(line)
        if "id" not in msg:
            continue
        reply = {"jsonrpc": "2.0", "id": msg["id"]}
        try:
            reply["result"] = answer(msg.get("method", ""), msg.get("params", {}))
        except LookupError:
            reply["error"] = {"code": -32601, "message": "Unsupported"}
        print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--stdio"]:
        serve()
    else:
        print(count("shell", sys.argv[1] if len(sys.argv) == 2 else None))
