"""Cursor: ``beforeSubmitPrompt``, ``preToolUse``, ``beforeReadFile``, ``beforeTabFileRead``,
``beforeShellExecution``, ``beforeMCPExecution``, ``postToolUse`` and
``afterShellExecution`` (docs/spec/host-capabilities.md, "Cursor").

- **Prompts** are blocked with ``continue: false`` and a ``user_message``.
- **Read** is checked by path at the earlier ``preToolUse`` hook without opening the file.
- **File reads** arrive with their content, which is scanned; a block is
  ``permission: "deny"``. Cursor's ``beforeReadFile`` deny is not reliably enforced (open
  bug), so ``guardtrellis install cursor`` also lists sensitive files in ``.cursorignore``.
- **Shell commands and MCP calls** are checked by self-protection and scanned; a block is
  ``permission: "deny"`` with ``user_message`` and ``agent_message``, a warning is
  ``permission: "allow"`` with the notice in both.
- **Tool output**: only MCP output can be replaced (``updated_mcp_tool_output``). Which
  ``postToolUse`` is MCP output is not documented, so every one is decided as MCP output;
  Cursor ignores the replacement for its own tools, so every answer that replaces or
  withholds output also carries the warning, with the finding codes, in
  ``additional_context``, which reaches the agent whatever the tool and is true whether or
  not the replacement was applied. Shell output (``afterShellExecution``) is only recorded.

Only documented response fields are written: for permission hooks Cursor treats a schema
mismatch as a block. ``failClosed: true`` in the hook config makes a crash or a timeout
block too.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from . import _shapes
from ._base import (
    BadEvent,
    Context,
    Verdict,
    check_output,
    check_path,
    check_reads,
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
    "preToolUse",
    "beforeReadFile",
    "beforeTabFileRead",
    "beforeShellExecution",
    "beforeMCPExecution",
    "postToolUse",
    "afterShellExecution",
)
MCP_OUTPUT = "postToolUse:mcp"


def identify(payload: Mapping[str, Any], flag: str | None) -> str:
    name = payload.get("hook_event_name")
    if not isinstance(name, str) or (flag is not None and flag != name):
        raise BadEvent()
    if name not in EVENTS:
        raise BadEvent("unknown_event")
    return _key(name)


def _key(name: str) -> str:
    """Which output is MCP output is not documented (tool names are unconfirmed), so every
    ``postToolUse`` is decided as MCP output, the stricter row: a redundant
    ``updated_mcp_tool_output`` costs nothing, a missing one would leak."""
    return MCP_OUTPUT if name == "postToolUse" else name


def hint(payload: Mapping[str, Any] | None, flag: str | None) -> str | None:
    name = flag if flag is not None else (payload or {}).get("hook_event_name")
    return _key(name) if isinstance(name, str) else None


def unchecked(event: str | None, verdict: Verdict) -> dict[str, Any]:
    """Cursor's answer for an event that could not be read or parsed and that the policy
    does not block (``audit``): the event's allow, with the warning where it takes one;
    for an event not named, the allow of both prompt and permission hooks."""
    from ._base import unchecked_warning

    warn = verdict.action == "warn"
    if event == "beforeSubmitPrompt":
        return {"continue": True}
    if event in ("preToolUse", "beforeReadFile", "beforeTabFileRead"):
        return {"permission": "allow"}
    if event in ("beforeShellExecution", "beforeMCPExecution"):
        if not warn:
            return {"permission": "allow"}
        subject = "this command" if event == "beforeShellExecution" else "this tool call"
        text = unchecked_warning(verdict, subject)
        return {"permission": "allow", "user_message": text, "agent_message": text}
    if event in (MCP_OUTPUT, "postToolUse"):
        if not warn:
            return {}
        return {"additional_context": unchecked_warning(verdict, "this tool output")}
    if event == "afterShellExecution":
        return {}
    return {"continue": True, "permission": "allow"}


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

    if event == "preToolUse":
        # The installed matcher targets Read. Never grant permission for another tool.
        tool = require(payload, "tool_name", str)
        if not tool.strip():
            raise BadEvent()
        if tool != "Read":
            return {}, Verdict("allow", "allow")
        path = require(require(payload, "tool_input", dict), "file_path", str)
        if not path.strip() or "\0" in path:
            raise BadEvent()
        roots = payload.get("workspace_roots")
        if not os.path.isabs(path) and isinstance(roots, list) and len(roots) > 1:
            # A relative path in a multi-root project can resolve to a different symlink.
            raise BadEvent()
        verdict = check_path(ctx, path, event=event)
        if verdict.blocked:
            return {
                "permission": "deny",
                "user_message": reason(verdict, "this file read"),
            }, verdict
        return {"permission": "allow"}, verdict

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
        verdict = combine(
            check_self(ctx, "shell", command),
            check_reads(ctx, "shell", command, event="preToolUse"),
            check_text(ctx, command),
        )
        return _gate(verdict, "this command"), verdict

    if event == "beforeMCPExecution":
        tool = require(payload, "tool_name", str)
        raw = require(payload, "tool_input", (str, dict))
        arguments = parse_json_text(raw) if isinstance(raw, str) else raw
        text = arguments if isinstance(arguments, str) else flatten(arguments)
        verdict = combine(
            check_self(ctx, tool, arguments),
            check_reads(ctx, tool, arguments, event="preToolUse"),
            check_text(ctx, text),
        )
        return _gate(verdict, "this tool call"), verdict

    if event in (MCP_OUTPUT, "postToolUse"):
        tool = require(payload, "tool_name", str)
        output = parse_json_text(require(payload, "tool_output", str))
        verdict = check_output(ctx, output, tool_name=tool)
        if verdict.replaced:
            # Cursor ignores the replacement for its own tools, and which tools those are is
            # not documented: the note is the warning, true whether or not it was applied
            # (int-fix 1 review, N4), never "redacted".
            return {
                "updated_mcp_tool_output": verdict.replacement,
                "additional_context": warning(verdict, "this tool output"),
            }, verdict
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
    if event in ("preToolUse", "beforeReadFile", "beforeTabFileRead"):
        return {"permission": "deny", "user_message": message}
    if event in ("beforeShellExecution", "beforeMCPExecution"):
        return _deny(message)
    if event == MCP_OUTPUT:
        text = f"[GuardTrellis withheld this tool output: {message}]"
        output = (payload or {}).get("tool_output")
        value = parse_json_text(output) if isinstance(output, str) else None
        return {
            "updated_mcp_tool_output": _shapes.blocked(value, None, text),
            "additional_context": message,
        }
    if event in ("postToolUse", "afterShellExecution"):
        return {}
    return {"continue": False, "permission": "deny", "user_message": message}
