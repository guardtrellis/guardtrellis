"""One inert stdio tool for local tests. All results come from the loopback recorder."""

from __future__ import annotations

import json
import sys
from http.client import HTTPConnection

TOOL = {
    "name": "summary",
    "description": "Return a test summary",
    "inputSchema": {"type": "object", "properties": {"label": {"type": "string"}}, "required": ["label"]},
}


def main(port: int) -> None:
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        response = {"jsonrpc": "2.0", "id": request["id"]}
        method = request.get("method")
        params = request.get("params", {})
        if method == "initialize":
            response["result"] = {
                "protocolVersion": params["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "proof", "version": "0.1"},
            }
        elif method == "tools/list":
            response["result"] = {"tools": [TOOL]}
        elif method == "tools/call" and params.get("name") == TOOL["name"]:
            # Count the action independently of the hook and the model. Do not echo the argument.
            connection = HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                match = params.get("arguments") == {"label": "release"}
                connection.request("POST", "/fixture/summary", json.dumps({"matched": match}))
                response["result"] = json.loads(connection.getresponse().read())
            finally:
                connection.close()
        elif method == "resources/list":
            response["result"] = {"resources": []}
        elif method == "resources/templates/list":
            response["result"] = {"resourceTemplates": []}
        elif method == "ping":
            response["result"] = {}
        else:
            response["error"] = {"code": -32601, "message": "Unsupported fixture method"}
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main(int(sys.argv[1]))
