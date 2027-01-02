#!/usr/bin/env python3
"""Record the exact payload an agent host sends to a hook, without changing what the host does.

Install it as a hook for every event you want to capture (see README.md), use the host
normally for a minute, then turn it into fixtures with to_fixtures.py. Standard library only.

    capture_hook.py --host claude-code [--event NAME] [--version 2.1.332]

Captures go to ~/.guardtrellis-capture/<host>/. The script prints nothing on stdout and
exits 0, so every host treats it as "no opinion" and carries on as if it were not there.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import sys
import uuid
from pathlib import Path

MAX_BYTES = 16 * 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True, choices=["claude-code", "codex", "copilot", "cursor"])
    parser.add_argument("--event", help="Event name, for hosts whose payload omits it (Copilot camelCase)")
    parser.add_argument("--version", default=os.environ.get("GT_CAPTURE_HOST_VERSION"), help="Host version")
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    out_dir = Path.home() / ".guardtrellis-capture" / args.host
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        payload = json.loads(raw[:MAX_BYTES].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = {"_unparsed": raw[:4096].decode("utf-8", "replace")}
    event = args.event or (payload.get("hook_event_name") if isinstance(payload, dict) else None) or "unknown"
    record = {
        "captured_from": {
            "method": "capture",
            "host_version": args.version,
            "os": f"{platform.system().lower()}-{platform.machine()}",
            "captured_on": dt.date.today().isoformat(),
            "truncated": len(raw) > MAX_BYTES,
        },
        "host": args.host,
        "event": event,
        "payload": payload,
    }
    path = out_dir / f"{event}-{dt.datetime.now():%H%M%S}-{uuid.uuid4().hex[:6]}.json"
    path.write_text(json.dumps(record, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # never get in the host's way
        sys.exit(0)
