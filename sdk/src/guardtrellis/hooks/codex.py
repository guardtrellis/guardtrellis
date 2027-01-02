"""Codex: ``UserPromptSubmit``, ``PreToolUse`` and ``PostToolUse``
(docs/spec/host-capabilities.md, "Codex").

- **Prompts** are blocked with ``decision: "block"``; warnings go into the model's context.
- **Before a tool runs** (``Bash``, ``apply_patch``, MCP and local tools), self-protection
  reads shell commands and patch headers, the arguments are scanned, and a block is
  ``permissionDecision: "deny"``.
  The local ``view_image`` tool also gets a sensitive-path check before the read, and so
  does a file a shell command would print.
- **After a tool runs**, Codex cannot edit the result: ``decision: "block"`` replaces what
  the model sees with the ``reason``. A redaction therefore travels as a block whose reason
  is the redacted output (``redact_via: block_with_reason``); a block's reason is a notice.

Codex 0.173+ supports blocking on hook failure. Hooks are trusted by their hash, so
``guardtrellis install codex`` keeps the hook command byte-stable across upgrades.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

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
    notice,
    reason,
    redaction_note,
    require,
    unchecked_warning,
    warning,
)

NAME = "codex"
EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse")
IMAGE_EVENT = "PreToolUse:view_image"


def _key(name: str, payload: Mapping[str, Any] | None) -> str:
    if name == "PreToolUse" and (payload or {}).get("tool_name") == "view_image":
        return IMAGE_EVENT
    return name


def identify(payload: Mapping[str, Any], flag: str | None) -> str:
    name = payload.get("hook_event_name")
    if not isinstance(name, str) or (flag is not None and flag != name):
        raise BadEvent()
    if name not in EVENTS:
        raise BadEvent("unknown_event")
    return _key(name, payload)


def hint(payload: Mapping[str, Any] | None, flag: str | None) -> str | None:
    if flag is not None:
        return _key(flag, payload)
    name = (payload or {}).get("hook_event_name")
    return _key(name, payload) if isinstance(name, str) else None


def _deny(text: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": text,
        }
    }


def _shown(value: Any) -> str:
    from . import _json

    return value if isinstance(value, str) else _json.dumps(value)


def handle(ctx: Context, payload: Mapping[str, Any]) -> tuple[dict[str, Any], Verdict]:
    event = ctx.event
    if event == "UserPromptSubmit":
        verdict = check_text(ctx, require(payload, "prompt", str))
        if verdict.blocked:
            return {"decision": "block", "reason": reason(verdict, "this prompt")}, verdict
        if verdict.action == "warn":
            text = warning(verdict, "this prompt")
            return {
                "hookSpecificOutput": {"hookEventName": event, "additionalContext": text}
            }, verdict
        return {}, verdict

    if event in ("PreToolUse", IMAGE_EVENT):
        tool = require(payload, "tool_name", str)
        arguments = require(payload, "tool_input", dict)
        # Keep ordinary tool argument and self-protection checks for image calls too.
        call = replace(ctx, event="PreToolUse") if event == IMAGE_EVENT else ctx
        verdict = combine(
            check_self(call, tool, arguments),
            check_reads(call, tool, arguments, event=IMAGE_EVENT),
            check_text(call, flatten(arguments)),
        )
        subject = "this tool call"
        if event == IMAGE_EVENT:
            path = require(arguments, "path", str)
            if not path.strip() or "\0" in path:
                raise BadEvent()
            verdict = combine(verdict, check_path(ctx, path, event=IMAGE_EVENT))
            subject = "this file read"
        if verdict.blocked:
            return _deny(reason(verdict, subject)), verdict
        if verdict.action == "warn":
            return {"systemMessage": warning(verdict, subject)}, verdict
        return {}, verdict

    if event == "PostToolUse":
        tool = require(payload, "tool_name", str)
        require(payload, "tool_input", dict)
        if "tool_response" not in payload:
            raise BadEvent()
        verdict = check_output(ctx, payload["tool_response"], tool_name=tool)
        if verdict.redacted:
            text = f"{redaction_note(verdict)}\n\n{_shown(verdict.replacement)}"
            return {"decision": "block", "reason": text}, verdict
        if verdict.blocked:
            text = f"{notice(verdict)} {reason(verdict, 'this tool output')}"
            return {"decision": "block", "reason": text}, verdict
        if verdict.action == "warn":
            return {"systemMessage": warning(verdict, "this tool output")}, verdict
        return {}, verdict

    raise BadEvent("unknown_event")


def fail_closed(
    event: str | None, message: str, payload: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Codex's block for an event that could not be decided. On ``PostToolUse`` the block's
    reason replaces the output the model sees."""
    del payload
    if event in ("PreToolUse", IMAGE_EVENT):
        return _deny(message)
    if event == "PostToolUse":
        return {
            "decision": "block",
            "reason": f"[GuardTrellis withheld this tool output: {message}]",
        }
    return {"decision": "block", "reason": message}


def unchecked(event: str | None, verdict: Verdict) -> dict[str, Any]:
    """Codex's answer for an event that could not be read or parsed and that the policy
    does not block (``audit``): the warning for a named event, else nothing."""
    if verdict.action != "warn":
        return {}
    if event == "UserPromptSubmit":
        text = unchecked_warning(verdict, "this prompt")
        return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": text}}
    if event in ("PreToolUse", IMAGE_EVENT):
        subject = "this file read" if event == IMAGE_EVENT else "this tool call"
        return {"systemMessage": unchecked_warning(verdict, subject)}
    if event == "PostToolUse":
        return {"systemMessage": unchecked_warning(verdict, "this tool output")}
    return {}
