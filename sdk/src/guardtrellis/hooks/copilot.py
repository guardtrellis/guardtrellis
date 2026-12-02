"""GitHub Copilot (CLI and cloud agent): ``userPromptSubmitted``, ``preToolUse`` and
``postToolUse`` (docs/spec/host-capabilities.md, "GitHub Copilot").

Both payload formats are read: camelCase (``toolName``, ``toolArgs``, ``toolResult``), which
carries no event name, so the hook config passes ``--event``; and snake_case
(``hook_event_name: "PreToolUse"``, ``tool_name``, ``tool_input``, ``tool_result``).
``toolArgs`` may be a JSON string or an object.

- **Prompts** cannot be stopped: config-file hooks' output on ``userPromptSubmitted`` is
  dropped, so findings are only recorded.
- **Before a tool runs**, a block is ``permissionDecision: "deny"`` with a reason. For the
  snake_case (Claude-compatible) format the same deny is also given in Claude Code's
  ``hookSpecificOutput`` form, since which one that format reads is not yet captured.
- **After a tool runs**, ``modifiedResult`` (``resultType``, ``textResultForLlm``) replaces
  the result, redacted or with a notice for a block. A warning is only recorded: the one
  channel would mean sending the original text, findings included, back through stdout.

A crash or non-zero exit on ``preToolUse`` denies the call, but a timeout lets it through:
the hook's internal deadline answers before the ``timeoutSec`` that install writes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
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
    notice,
    parse_json_text,
    reason,
    redaction_note,
    require,
)

NAME = "copilot"
EVENTS = ("userPromptSubmitted", "preToolUse", "postToolUse")
# snake_case payloads name their events as Claude Code does.
SNAKE_EVENTS = {
    "UserPromptSubmit": "userPromptSubmitted",
    "PreToolUse": "preToolUse",
    "PostToolUse": "postToolUse",
}


def _payload_event(payload: Mapping[str, Any]) -> str | None:
    name = payload.get("hook_event_name")
    if name is None:
        return None
    if not isinstance(name, str):
        raise BadEvent()
    return SNAKE_EVENTS.get(name, name)


def identify(payload: Mapping[str, Any], flag: str | None) -> str:
    named = _payload_event(payload)
    if flag is not None and named is not None and flag != named:
        raise BadEvent()
    event = flag or named
    if event is None:
        raise BadEvent()
    if event not in EVENTS:
        raise BadEvent("unknown_event")
    return event


def hint(payload: Mapping[str, Any] | None, flag: str | None) -> str | None:
    if flag is not None:
        return flag
    try:
        return _payload_event(payload or {})
    except BadEvent:
        return None


def _snake(payload: Mapping[str, Any]) -> bool:
    return "hook_event_name" in payload or "tool_name" in payload


def _tool(payload: Mapping[str, Any]) -> tuple[str, Any]:
    if _snake(payload):
        name, arguments = require(payload, "tool_name", str), payload.get("tool_input")
    else:
        name, arguments = require(payload, "toolName", str), payload.get("toolArgs")
    if isinstance(arguments, str):
        arguments = parse_json_text(arguments)
    elif not isinstance(arguments, dict):
        raise BadEvent()
    return name, arguments


def _result(payload: Mapping[str, Any]) -> tuple[str, str]:
    if _snake(payload):
        result = require(payload, "tool_result", dict)
        return require(result, "result_type", str), require(result, "text_result_for_llm", str)
    result = require(payload, "toolResult", dict)
    return require(result, "resultType", str), require(result, "textResultForLlm", str)


def _deny(text: str, payload: Mapping[str, Any] | None) -> dict[str, Any]:
    response: dict[str, Any] = {"permissionDecision": "deny", "permissionDecisionReason": text}
    if payload is not None and _snake(payload):
        response["hookSpecificOutput"] = {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": text,
        }
    return response


def _modified(result_type: str, text: str) -> dict[str, Any]:
    # resultType is echoed back unscanned, so only an enum-like value ("success",
    # "failure"...) is kept; anything else could carry event text (found by fuzzing, WS1.4b).
    if not _shapes.enum_like(result_type):
        result_type = "failure"
    return {"modifiedResult": {"resultType": result_type, "textResultForLlm": text}}


def handle(ctx: Context, payload: Mapping[str, Any]) -> tuple[dict[str, Any], Verdict]:
    event = ctx.event
    if event == "userPromptSubmitted":
        return {}, check_text(ctx, require(payload, "prompt", str))

    if event == "preToolUse":
        tool, arguments = _tool(payload)
        text = arguments if isinstance(arguments, str) else flatten(arguments)
        verdict = combine(check_self(ctx, tool, arguments), check_text(ctx, text))
        if verdict.blocked:
            return _deny(reason(verdict, "this tool call"), payload), verdict
        return {}, verdict

    if event == "postToolUse":
        _tool(payload)
        result_type, text = _result(payload)
        verdict = check_output(ctx, text)
        if verdict.redacted:
            note = redaction_note(verdict)
            return _modified(result_type, f"{verdict.replacement}\n\n[{note}]"), verdict
        if verdict.replaced:
            return _modified(result_type, notice(verdict)), verdict
        # A warning would have to resend the original text, findings included, as
        # modifiedResult (Copilot has no separate context channel), so it is only recorded,
        # and recorded as what it is: a log.
        if verdict.action == "warn":
            verdict = replace(verdict, action="log")
        return {}, verdict

    raise BadEvent("unknown_event")


def fail_closed(
    event: str | None, message: str, payload: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Copilot's deny for an event that could not be decided; prompts cannot be stopped."""
    if event == "userPromptSubmitted":
        return {}
    if event == "postToolUse":
        result_type = "failure"
        if payload is not None:
            try:
                result_type = _result(payload)[0]
            except BadEvent:
                pass
        return _modified(result_type, f"[GuardTrellis withheld this tool output: {message}]")
    return _deny(message, payload)


def fail_closed_either(message: str, payload: Mapping[str, Any] | None) -> dict[str, Any]:
    """For an event whose payload contradicts --event: an answer that denies the call and
    replaces the output, right with exit 0 whichever event it really is."""
    text = f"[GuardTrellis withheld this tool output: {message}]"
    return {**_deny(message, payload), **_modified("failure", text)}
