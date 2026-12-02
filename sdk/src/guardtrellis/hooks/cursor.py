"""Cursor: ``beforeSubmitPrompt``, ``beforeReadFile``, ``beforeTabFileRead``,
``beforeShellExecution``, ``beforeMCPExecution``, ``postToolUse`` and
``afterShellExecution`` (docs/spec/host-capabilities.md, "Cursor").

- **Prompts** are blocked with ``continue: false`` and a ``user_message``.
- **File reads** arrive with their content, which is scanned; a block is
  ``permission: "deny"``. Cursor's ``beforeReadFile`` deny is not reliably enforced (open
  bug), so ``guardtrellis install cursor`` also lists sensitive files in ``.cursorignore``.
- **Shell commands and MCP calls** are checked by self-protection and scanned; a block is
  ``permission: "deny"`` with ``user_message`` and ``agent_message``, a warning is
  ``permission: "allow"`` with the notice in both.
- **Tool output**: only MCP output can be replaced (``updated_mcp_tool_output``); other
  output can only be warned about, and shell output only recorded.

Only documented response fields are written: for permission hooks Cursor treats a schema
mismatch as a block. ``failClosed: true`` in the hook config makes a crash or a timeout
block too.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from . import _shapes
from ._base import (
    BadEvent,
    Context,
    Verdict,
    check_output,
    check_self,
    check_text,
    combine,
    flatten,
    parse_json_text,
    reason,
    require,
    warning,
)

NAME = "cursor"
EVENTS = (
    "beforeSubmitPrompt",
    "beforeReadFile",
    "beforeTabFileRead",
    "beforeShellExecution",
    "beforeMCPExecution",
    "postToolUse",
    "afterShellExecution",
)
MCP_OUTPUT = "postToolUse:mcp"
_MCP_PREFIXES = ("mcp:", "mcp__", "mcp_")


def _is_mcp(payload: Mapping[str, Any]) -> bool:
    tool = payload.get("tool_name")
    named = isinstance(tool, str) and tool.casefold().startswith(_MCP_PREFIXES)
    return named or "mcp_server_name" in payload


def identify(payload: Mapping[str, Any], flag: str | None) -> str:
    name = payload.get("hook_event_name")
    if not isinstance(name, str) or (flag is not None and flag != name):
        raise BadEvent()
    if name not in EVENTS:
        raise BadEvent("unknown_event")
    if name == "postToolUse" and _is_mcp(payload):
        return MCP_OUTPUT
    return name


def hint(payload: Mapping[str, Any] | None, flag: str | None) -> str | None:
    payload = payload or {}
    name = payload.get("hook_event_name")
    name = name if isinstance(name, str) else flag
    if name == "postToolUse" and _is_mcp(payload):
        return MCP_OUTPUT
    return name


def _deny(text: str) -> dict[str, Any]:
    return {"permission": "deny", "user_message": text, "agent_message": text}


def _gate(verdict: Verdict, subject: str) -> dict[str, Any]:
    if verdict.blocked:
        return _deny(reason(verdict, subject))
    if verdict.action == "warn":
        text = warning(verdict, subject)
        return {"permission": "allow", "user_message": text, "agent_message": text}
    return {"permission": "allow"}


def handle(ctx: Context, payload: Mapping[str, Any]) -> tuple[dict[str, Any], Verdict]:
    event = ctx.event
    if event == "beforeSubmitPrompt":
        verdict = check_text(ctx, require(payload, "prompt", str))
        if verdict.blocked:
            return {"continue": False, "user_message": reason(verdict, "this prompt")}, verdict
        return {"continue": True}, verdict

    if event in ("beforeReadFile", "beforeTabFileRead"):
        path = require(payload, "file_path", str)
        verdict = check_text(ctx, require(payload, "content", str), file_path=path)
        if verdict.blocked:
            return {
                "permission": "deny",
                "user_message": reason(verdict, "this file read"),
            }, verdict
        return {"permission": "allow"}, verdict

    if event == "beforeShellExecution":
        command = require(payload, "command", str)
        verdict = combine(check_self(ctx, "shell", command), check_text(ctx, command))
        return _gate(verdict, "this command"), verdict

    if event == "beforeMCPExecution":
        tool = require(payload, "tool_name", str)
        raw = require(payload, "tool_input", (str, dict))
        arguments = parse_json_text(raw) if isinstance(raw, str) else raw
        text = arguments if isinstance(arguments, str) else flatten(arguments)
        verdict = combine(check_self(ctx, tool, arguments), check_text(ctx, text))
        return _gate(verdict, "this tool call"), verdict

    if event in (MCP_OUTPUT, "postToolUse"):
        tool = require(payload, "tool_name", str)
        output = parse_json_text(require(payload, "tool_output", str))
        verdict = check_output(ctx, output, tool_name=tool)
        if verdict.replaced:
            return {"updated_mcp_tool_output": verdict.replacement}, verdict
        if verdict.action == "warn":
            return {"additional_context": warning(verdict, "this tool output")}, verdict
        return {}, verdict

    if event == "afterShellExecution":
        require(payload, "command", str)
        return {}, check_text(ctx, require(payload, "output", str))

    raise BadEvent("unknown_event")


def fail_closed(
    event: str | None, message: str, payload: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Cursor's block for an event that could not be decided. Output hooks that cannot
    block get an empty answer; the exit status 2 still tells Cursor it failed."""
    if event == "beforeSubmitPrompt":
        return {"continue": False, "user_message": message}
    if event in ("beforeReadFile", "beforeTabFileRead"):
        return {"permission": "deny", "user_message": message}
    if event in ("beforeShellExecution", "beforeMCPExecution"):
        return _deny(message)
    if event == MCP_OUTPUT:
        text = f"[GuardTrellis withheld this tool output: {message}]"
        output = (payload or {}).get("tool_output")
        value = parse_json_text(output) if isinstance(output, str) else None
        return {"updated_mcp_tool_output": _shapes.blocked(value, None, text)}
    if event in ("postToolUse", "afterShellExecution"):
        return {}
    return {"continue": False, "permission": "deny", "user_message": message}
