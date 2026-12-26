"""Claude Code: ``UserPromptSubmit``, ``PreToolUse``, ``PostToolUse`` and
``PostToolUseFailure`` (docs/spec/host-capabilities.md, "Claude Code").

- **Prompts** are blocked with ``decision: "block"``; warnings go into the model's context
  (``additionalContext``) and to the user (``systemMessage``). Claude Code reads a file the
  prompt mentions with ``@`` itself, with no tool call, so those files are checked here.
- **Before a tool runs**, ``Read``, ``Edit``, ``MultiEdit``, ``Write`` and ``NotebookEdit``
  are checked against the sensitive-path rules (a read only carries its path), every call
  that can change files is checked by self-protection, a shell command or ``Grep`` that
  would show a sensitive file is checked as a read of it, and the arguments of every tool but
  ``Read`` are scanned. A block is ``permissionDecision: "deny"``.
- **After a tool runs**, its output is redacted through ``updatedToolOutput`` in the tool's
  own output shape (``_base.check_output``); a block replaces the output with a notice in
  the same shape, because ``decision: "block"`` would still show the original.
- **Failed tools** can only get context: a finding in the error text is recorded and the
  model is warned not to repeat it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from . import _shapes
from ._base import (
    BadEvent,
    Context,
    Verdict,
    check_mentions,
    check_output,
    check_path,
    check_reads,
    check_self,
    check_text,
    codes_text,
    combine,
    flatten,
    reason,
    redaction_note,
    require,
    unchecked_warning,
    warning,
)

NAME = "claude-code"
EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure")
READ_EVENT = "PreToolUse:Read"
FILE_EVENT = "UserPromptSubmit:file"  # a file the prompt mentions with @ (decision table)
# Tools that read or rewrite a file by path, and the argument holding the path.
PATH_TOOLS = {
    "Read": "file_path",
    "Edit": "file_path",
    "MultiEdit": "file_path",
    "Write": "file_path",
    "NotebookEdit": "notebook_path",
}


def identify(payload: Mapping[str, Any], flag: str | None) -> str:
    name = payload.get("hook_event_name")
    if not isinstance(name, str) or (flag is not None and flag != name):
        raise BadEvent()
    if name not in EVENTS:
        raise BadEvent("unknown_event")
    if name == "PreToolUse" and payload.get("tool_name") == "Read":
        return READ_EVENT
    return name


def hint(payload: Mapping[str, Any] | None, flag: str | None) -> str | None:
    """The event as best known: --event first (install always writes it), then the
    payload's name."""
    payload = payload or {}
    named = payload.get("hook_event_name")
    name = flag or (named if isinstance(named, str) else None)
    if name == "PreToolUse" and payload.get("tool_name") == "Read":
        return READ_EVENT
    return name


def _hook_output(event: str, **fields: Any) -> dict[str, Any]:
    return {"hookSpecificOutput": {"hookEventName": event, **fields}}


def _deny(text: str) -> dict[str, Any]:
    return _hook_output("PreToolUse", permissionDecision="deny", permissionDecisionReason=text)


def _warn(event: str, text: str) -> dict[str, Any]:
    return {**_hook_output(event, additionalContext=text), "systemMessage": text}


def handle(ctx: Context, payload: Mapping[str, Any]) -> tuple[dict[str, Any], Verdict]:
    event = ctx.event
    if event == "UserPromptSubmit":
        prompt = require(payload, "prompt", str)
        verdict = combine(
            check_text(ctx, prompt),
            check_mentions(ctx, prompt, path_event=READ_EVENT, content_event=FILE_EVENT),
        )
        if verdict.blocked:
            return {"decision": "block", "reason": reason(verdict, "this prompt")}, verdict
        if verdict.action == "warn":
            return _warn(event, warning(verdict, "this prompt")), verdict
        return {}, verdict

    if event in ("PreToolUse", READ_EVENT):
        tool = require(payload, "tool_name", str)
        arguments = require(payload, "tool_input", dict)
        verdicts: list[Verdict] = []
        key = PATH_TOOLS.get(tool)
        if key is not None:
            verdicts.append(check_path(ctx, require(arguments, key, str), event=READ_EVENT))
        verdicts.append(check_self(ctx, tool, arguments))
        verdicts.append(check_reads(ctx, tool, arguments, event=READ_EVENT))
        if event == "PreToolUse":
            verdicts.append(check_text(ctx, flatten(arguments)))
        verdict = combine(*verdicts)
        subject = "this file read" if event == READ_EVENT else "this tool call"
        if verdict.blocked:
            return _deny(reason(verdict, subject)), verdict
        if verdict.action == "warn":
            return _warn("PreToolUse", warning(verdict, subject)), verdict
        return {}, verdict

    if event == "PostToolUse":
        tool = require(payload, "tool_name", str)
        arguments = require(payload, "tool_input", dict)
        if "tool_response" not in payload:
            raise BadEvent()
        path = arguments.get("file_path") if tool == "Read" else None
        verdict = check_output(
            ctx,
            payload["tool_response"],
            tool_name=tool,
            file_path=path if isinstance(path, str) else None,
        )
        if verdict.replaced:
            note = (
                redaction_note(verdict) if verdict.redacted else reason(verdict, "this tool output")
            )
            output = _hook_output(
                event, updatedToolOutput=verdict.replacement, additionalContext=note
            )
            return output, verdict
        if verdict.action == "warn":
            return _warn(event, warning(verdict, "this tool output")), verdict
        return {}, verdict

    if event == "PostToolUseFailure":
        require(payload, "tool_name", str)
        verdict = check_text(ctx, require(payload, "error", str))
        if verdict.action in ("warn", "redact", "block"):
            text = (
                f"GuardTrellis warning: the failed tool's error text contains "
                f"{codes_text(verdict)}. Claude Code cannot redact error text; do not "
                "repeat or use it."
            )
            return _warn(event, text), verdict
        return {}, verdict

    raise BadEvent("unknown_event")


def fail_closed(
    event: str | None, message: str, payload: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Claude Code's block for an event that could not be decided."""
    if event in ("PreToolUse", READ_EVENT):
        return _deny(message)
    if event == "PostToolUse":
        # Always replace the output, in the tool's own shape where it can be known.
        payload = payload or {}
        tool = payload.get("tool_name")
        tool = tool if isinstance(tool, str) else None
        text = f"[GuardTrellis withheld this tool output: {message}]"
        if "tool_response" in payload:
            replacement = _shapes.blocked(payload["tool_response"], tool, text)
        else:
            replacement = _shapes.placeholder(tool, text)
        return _hook_output(event, updatedToolOutput=replacement, additionalContext=message)
    if event == "PostToolUseFailure":
        return _warn(event, message)
    return {"decision": "block", "reason": message}


_SUBJECTS = {
    "UserPromptSubmit": "this prompt",
    "PreToolUse": "this tool call",
    READ_EVENT: "this file read",
    "PostToolUse": "this tool output",
    "PostToolUseFailure": "this tool's error text",
}


def unchecked(event: str | None, verdict: Verdict) -> dict[str, Any]:
    """Claude Code's answer for an event that could not be read or parsed and that the
    policy does not block (``audit``): the warning for a named event, else nothing."""
    if verdict.action != "warn" or event not in _SUBJECTS:
        return {}
    name = "PreToolUse" if event == READ_EVENT else event
    return _warn(name, unchecked_warning(verdict, _SUBJECTS[event]))
