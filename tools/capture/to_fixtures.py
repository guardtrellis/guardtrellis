#!/usr/bin/env python3
"""Turn raw captures into scrubbed fixtures under tests/fixtures/hosts/<host>/.

    to_fixtures.py ~/.guardtrellis-capture [--repo PATH]

Scrubbing: replace the home, project and transcript paths. Identifiers (session, conversation,
generation, turn, tool-use ids) become stable placeholders, e-mail addresses are dropped,
and long text fields are cut to 2,000 characters. Review every file before committing it:
use a throwaway project with no real secrets while capturing.
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
from pathlib import Path

ID_KEYS = {
    "session_id",
    "sessionId",
    "conversation_id",
    "generation_id",
    "turn_id",
    "turnId",
    "tool_use_id",
    "tool_call_id",
    "toolCallId",
    "prompt_id",
}
EMAIL_KEYS = {"user_email"}
MAX_TEXT = 2000


def scrub(value, home: str, ids: dict[str, str], key: str = "", project: str = ""):
    if isinstance(value, dict):
        return {k: scrub(v, home, ids, k, project) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v, home, ids, key, project) for v in value]
    if isinstance(value, str):
        if key in EMAIL_KEYS:
            return None
        if key in ID_KEYS:
            ids.setdefault(value, f"{key}-{len(ids) + 1}")
            return ids[value]
        # Both Codex and Claude Code include the session ID in the transcript name.
        if key == "transcript_path" and value:
            return "/home/user/transcript.jsonl"
        if project and (value == project or value.startswith((project + "/", project + "\\"))):
            value = "/home/user/my-project" + value[len(project) :].replace("\\", "/")
        else:
            value = value.replace(home, "/home/user")
        value = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "user@example.com", value)
        return value[:MAX_TEXT]
    return value


def write_fixture(root: Path, record: dict) -> None:
    host, event, payload = record["host"], record["event"], record["payload"]
    meta = record["captured_from"]
    version = meta.get("host_version")
    if (
        host not in {"claude-code", "copilot", "codex", "cursor"}
        or not re.fullmatch(r"[A-Za-z0-9_]+(?::[A-Za-z0-9_]+)?", event)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]*", version or "")
        or meta.get("truncated")
        or not isinstance(payload, dict)
        or "_unparsed" in payload
    ):
        raise ValueError("need a complete, versioned hook capture")
    if host == "claude-code" and event == "PreToolUse" and payload.get("tool_name") == "Read":
        record["event"] = "PreToolUse:Read"
    if host == "codex" and event == "PreToolUse" and payload.get("tool_name") == "view_image":
        record["event"] = "PreToolUse:view_image"
    viewer = payload.get("toolName", payload.get("tool_name")) in ("view", "Read")
    if host == "copilot" and event == "preToolUse" and viewer:
        record["event"] = "preToolUse:view"
    variant = ".snake_case" if host == "copilot" and "hook_event_name" in payload else ""
    stem = f"captured-{version}-{record['event'].replace(':', '__')}{variant}"
    directory = root / host
    directory.mkdir(parents=True, exist_ok=True)
    # Repeated events are common. Preserve each one and any previously reviewed file.
    for index in itertools.count(1):
        suffix = "" if index == 1 else f".{index}"
        try:
            with (directory / f"{stem}{suffix}.json").open("x", encoding="utf-8") as target:
                target.write(json.dumps(record, indent=2) + "\n")
        except FileExistsError:
            continue
        return


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("captures", type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    home = str(Path.home())
    written = 0
    for path in sorted(args.captures.rglob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        ids: dict[str, str] = {}
        payload = record["payload"]
        project = payload.get("cwd") if isinstance(payload, dict) else None
        record["payload"] = scrub(
            payload, home, ids, project=project if isinstance(project, str) else ""
        )
        try:
            write_fixture(args.repo / "tests" / "fixtures" / "hosts", record)
        except ValueError as error:
            parser.error(str(error))
        written += 1
    print(f"wrote {written} fixtures; review them before committing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
