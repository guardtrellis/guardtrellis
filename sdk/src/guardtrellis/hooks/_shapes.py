"""Replacement tool output in the original output's shape.

Claude Code checks ``updatedToolOutput`` against a built-in tool's output schema and shows
the original when it does not match (docs/spec/decision-table.md), so a block that replaces
the output must keep every key and JSON type. ``blocked`` does that for any shape: the
first text field gets the notice, other strings are emptied, lists of strings are emptied,
and booleans, nulls, small numbers and known enum values (``type: "text"``, ``mode``...) are
kept; numbers of seven or more digits become 0, and every key outside a closed set
(``KNOWN_KEYS``) is dropped with its value, at any depth, scanned clean or not. Nothing the
event chose comes back: a key or an enum value is kept only from a closed set.
Some tools need a fixed response with no data from the original. Every built-in tool of
Claude Code 2.1.335 was tried in the real client (``tools/capture/claude_outputs.py``); the
examples are in ``sdk/tests/hooks/fixtures``. A tool a later version adds may be missing.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from ._json import Number

# Keys whose values are a schema's enum (Read's "type": "text", Grep's "mode"...).
_ENUM_KEYS = frozenset({"type", "mode", "resultType", "result_type", "kind", "codeText", "status"})
# The values a withheld answer keeps under those keys: the ones Claude Code's built-in tool
# outputs (sdk/tests/hooks/fixtures), MCP content blocks and HTTP status texts use. Any
# other value, short and letter-only or not, is emptied like any string: it was not scanned
# and could carry anything (the WS1.4b review echoed a marker as "type").
_ENUM_VALUES: dict[str, frozenset[str]] = {
    "type": frozenset(
        {"text", "image", "notebook", "pdf", "create", "update", "audio", "resource",
         "resource_link", "base64"}
    ),
    "mode": frozenset({"content", "files_with_matches", "count"}),
    "codeText": frozenset(
        {"OK", "Created", "Accepted", "No Content", "Moved Permanently", "Found", "See Other",
         "Not Modified", "Temporary Redirect", "Permanent Redirect", "Bad Request",
         "Unauthorized", "Forbidden", "Not Found", "Method Not Allowed", "Not Acceptable",
         "Request Timeout", "Conflict", "Gone", "Too Many Requests", "Internal Server Error",
         "Bad Gateway", "Service Unavailable", "Gateway Timeout"}
    ),
    "resultType": frozenset({"success"}),
    "result_type": frozenset({"success"}),
}  # fmt: skip


def enum_value(key: str | None, value: str) -> bool:
    """Whether a withheld answer keeps ``value`` under ``key``: a known enum value only."""
    return key is not None and value in _ENUM_VALUES.get(key, ())


_LARGE = 1_000_000


def long_number(value: Any) -> bool:
    """A number of seven or more digits (a card or phone number may be one), however it is
    written: an int, a float, or a JSON number kept as its text."""
    if isinstance(value, bool) or not isinstance(value, int | float | Number):
        return False
    if isinstance(value, int | float) and abs(value) >= _LARGE:
        return True
    text: str = value.text if isinstance(value, Number) else repr(value)
    mantissa = text.lower().partition("e")[0]
    return sum(char.isdigit() for char in mantissa) >= len(str(_LARGE))


# Keys a replacement echoes without a scan: those of Claude Code's built-in tool outputs
# (the goldens) and of MCP content blocks. Any other key is kept only once scanned clean.
KNOWN_KEYS = frozenset(
    {
        "type", "file", "filePath", "content", "numLines", "startLine", "totalLines",
        "base64", "originalSize", "mode", "numFiles", "filenames", "numMatches", "stdout",
        "stderr", "interrupted", "isImage", "returnCodeInterpretation", "noOutputExpected",
        "bytes", "code", "codeText", "result", "durationMs", "url", "truncated",
        "oldString", "newString", "originalFile", "structuredPatch", "oldStart",
        "oldLines", "newStart", "newLines", "lines", "userModified", "replaceAll", "text",
        "structuredContent", "isError", "data", "mimeType", "source", "media_type",
        "resource", "uri", "annotations", "appliedLimit", "query", "results", "title",
    }
)  # fmt: skip
# Where a tool's text goes, in order of preference; otherwise the first string leaf.
_TEXT_KEYS = (
    "content",
    "stdout",
    "result",
    "text",
    "output",
    "textResultForLlm",
    "text_result_for_llm",
)


Keep = Callable[[str], bool]


def _first_text_path(value: Any, keep: Keep) -> tuple[Any, ...] | None:
    """Where the notice goes: the first string under a text key, else the first string,
    among the keys that are kept."""
    fallback: tuple[Any, ...] | None = None
    stack: list[tuple[tuple[Any, ...], str | None, Any]] = [((), None, value)]
    while stack:
        path, key, item = stack.pop()
        if isinstance(item, str):
            if key in _TEXT_KEYS:
                return path
            if fallback is None and not enum_value(key, item):
                fallback = path
        elif isinstance(item, Mapping):
            stack.extend(
                reversed([((*path, k), str(k), v) for k, v in item.items() if keep(str(k))])
            )
        elif isinstance(item, list):
            stack.extend(reversed([((*path, i), None, v) for i, v in enumerate(item)]))
    return fallback


def _blank(
    value: Any, key: str | None, path: tuple[Any, ...], target: Any, text: str, keep: Keep
) -> Any:
    if isinstance(value, str):
        if path == target:
            return text
        if enum_value(key, value):
            return value
        return ""
    if isinstance(value, Mapping):
        return {
            k: _blank(v, str(k), (*path, k), target, text, keep)
            for k, v in value.items()
            if keep(str(k))
        }
    if isinstance(value, list):
        kept = [
            _blank(item, None, (*path, index), target, text, keep)
            for index, item in enumerate(value)
            if not isinstance(item, str) or (*path, index) == target
        ]
        return kept
    if long_number(value):
        # Long numbers can be card or phone numbers; counts and line numbers stay.
        return 0
    return value


def safe_key(key: str) -> bool:
    return key in KNOWN_KEYS


def _fixed_notice(tool: str | None, text: str) -> dict[str, Any] | None:
    """Use a closed response where dropping an unfamiliar field breaks the entire shape.

    These fields apply only to these built-ins. Never whitelist them for arbitrary
    payloads, copy unknown objects or return unscanned text from the original.
    """
    if tool == "NotebookEdit":
        return {
            "new_source": text,
            "old_source": "",
            "old_cell_type": "code",
            "cell_type": "code",
            "language": "",
            "edit_mode": "replace",
            "cell_id": "",
            "error": "",
            "notebook_path": "",
            "original_file": "",
            "updated_file": "",
        }
    if tool == "ListAgents":
        return {"listing": text, "sections": [], "notes": []}
    if tool == "ToolSearch":
        return {"matches": [], "query": text, "total_deferred_tools": 0}
    if tool == "Agent":
        # The finished form also answers for one started in the background: it has a text.
        return {
            "status": "completed",
            "prompt": "",
            "agentId": "",
            "agentType": "",
            "content": [{"type": "text", "text": text}],
            "totalDurationMs": 0,
            "totalTokens": 0,
            "totalToolUseCount": 0,
            "usage": {
                "input_tokens": 0,
                "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 0,
                "output_tokens": 0,
                "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
                "service_tier": "standard",
                "cache_creation": {
                    "ephemeral_1h_input_tokens": 0,
                    "ephemeral_5m_input_tokens": 0,
                },
            },
        }
    if tool == "WebSearch":
        return {"query": "", "results": [text], "durationSeconds": 0}
    if tool == "Workflow":
        return {"status": "async_launched", "taskId": "", "summary": text}
    if tool == "CronCreate":
        return {"id": text, "humanSchedule": "", "recurring": False}
    if tool == "CronDelete":
        return {"id": text}
    if tool == "CronList":
        return {"jobs": [{"id": "", "cron": "", "humanSchedule": "", "prompt": text}]}
    if tool == "EnterWorktree":
        return {"worktreePath": "", "message": text}
    if tool == "ExitWorktree":
        return {"action": "keep", "originalCwd": "", "worktreePath": "", "message": text}
    if tool == "Monitor":
        return {"taskId": text, "timeoutMs": 0}
    if tool == "SendMessage":
        return {"success": False, "message": text}
    if tool == "Skill":
        return {"success": False, "commandName": text}
    if tool == "TaskStop":
        return {"message": text, "task_id": "", "task_type": ""}
    if tool == "AskUserQuestion":
        # Without a question and an answer to it the model would read that the user gave none.
        option = {"label": "", "description": ""}
        question = {
            "question": "Answer",
            "header": "",
            "options": [option, option],
            "multiSelect": False,
        }
        return {"questions": [question], "answers": {"Answer": text}}
    if tool == "EnterPlanMode":
        return {"message": text}
    if tool == "ExitPlanMode":
        return {"plan": text, "isAgent": False, "filePath": ""}
    # No field of these two can carry the notice: it goes in the added context alone. The
    # model reads "1 finding reported" and "Next wakeup scheduled"; zeros would tell it that
    # nothing was reported and that its loop has ended.
    if tool == "ReportFindings":
        return {"count": 1, "findings": []}
    if tool == "ScheduleWakeup":
        return {"scheduledFor": 1, "clampedDelaySeconds": 0, "wasClamped": False}
    return None


def blocked(value: Any, tool_name: str | None, text: str) -> Any:
    """``value`` with every string withheld and ``text`` (the notice) where the tool's text
    was. A scalar becomes the notice; a container without strings keeps its shape. Only
    ``KNOWN_KEYS`` are copied, at every depth. Other keys are dropped with their values, even
    one scanned clean, so a withheld answer carries nothing of the original's own (half of
    a secret split over two keys scans clean on its own)."""
    if not isinstance(value, Mapping | list):
        return text
    if isinstance(value, Mapping):
        fixed = _fixed_notice(tool_name, text)
        if fixed is not None:
            return fixed
        # A notebook, image or PDF has no place for a notice; the text form of Read has.
        if tool_name == "Read" and value.get("type") != "text":
            value = _TEMPLATES["Read"]
        # On successful writes Claude renders the path alone, so a notice put in
        # content is invisible. Do not echo the actual path, even on this branch.
        if tool_name == "Write" and isinstance(value.get("filePath"), str):
            return _blank(value, None, (), ("filePath",), text, safe_key)
    return _blank(value, None, (), _first_text_path(value, safe_key), text, safe_key)


# Claude Code built-in tools' output shapes (golden: sdk/tests/hooks/fixtures), for a
# placeholder when the event could not be read and its own output is not at hand.
_TEMPLATES: dict[str, Any] = {
    "Read": {
        "type": "text",
        "file": {"filePath": "", "content": "", "numLines": 1, "startLine": 1, "totalLines": 1},
    },
    "Bash": {"stdout": "", "stderr": "", "interrupted": False, "isImage": False},
    "Grep": {"mode": "content", "numFiles": 0, "filenames": [], "content": "", "numLines": 0},
    "Glob": {"filenames": [""], "durationMs": 0, "numFiles": 1, "truncated": False},
    "WebFetch": {
        "bytes": 0,
        "code": 200,
        "codeText": "OK",
        "result": "",
        "durationMs": 0,
        "url": "",
    },
    "Edit": {
        "filePath": "",
        "oldString": "",
        "newString": "",
        "originalFile": "",
        "structuredPatch": [],
        "userModified": False,
        "replaceAll": False,
    },
    "Write": {
        "type": "update",
        "filePath": "",
        "content": "",
        "structuredPatch": [],
        "originalFile": "",
    },
}


def placeholder(tool_name: str | None, text: str) -> Any:
    """A replacement carrying ``text`` in a built-in tool's shape, or ``text`` itself
    (accepted for MCP output) when the tool is not a known built-in."""
    fixed = _fixed_notice(tool_name, text)
    if fixed is not None:
        return fixed
    template = _TEMPLATES.get(tool_name or "")
    if template is None:
        return text
    return blocked(template, tool_name, text)
