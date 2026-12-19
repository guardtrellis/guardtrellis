#!/usr/bin/env python3
"""Turn raw captures into scrubbed fixtures under tests/fixtures/hosts/<host>/.

    to_fixtures.py ~/.guardtrellis-capture [--repo PATH]

Scrubbing: the home directory becomes /home/user, identifiers (session, conversation,
generation, turn, tool-use ids) become stable placeholders, e-mail addresses are dropped,
and long text fields are cut to 2,000 characters. Review every file before committing it:
use a throwaway project with no real secrets while capturing.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ID_KEYS = {"session_id", "sessionId", "conversation_id", "generation_id", "turn_id", "tool_use_id", "prompt_id"}
EMAIL_KEYS = {"user_email"}
MAX_TEXT = 2000


def scrub(value, home: str, ids: dict[str, str], key: str = ""):
    if isinstance(value, dict):
        return {k: scrub(v, home, ids, k) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v, home, ids, key) for v in value]
    if isinstance(value, str):
        if key in EMAIL_KEYS:
            return None
        if key in ID_KEYS:
            ids.setdefault(value, f"{key}-{len(ids) + 1}")
            return ids[value]
        value = value.replace(home, "/home/user")
        value = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "user@example.com", value)
        return value[:MAX_TEXT]
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("captures", type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    home = str(Path.home())
    written = 0
    for path in sorted(args.captures.rglob("*.json")):
        record = json.loads(path.read_text())
        ids: dict[str, str] = {}
        record["payload"] = scrub(record["payload"], home, ids)
        payload = record["payload"]
        tool = (payload.get("tool_name") or payload.get("toolName")) if isinstance(payload, dict) else None
        suffix = f"__{re.sub(r'[^A-Za-z0-9]+', '_', tool)}" if tool else ""
        version = record["captured_from"].get("host_version") or "unknown"
        target = args.repo / "tests" / "fixtures" / "hosts" / record["host"] / f"captured-{version}-{record['event']}{suffix}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(record, indent=2) + "\n")
        written += 1
    print(f"wrote {written} fixtures; review them before committing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
