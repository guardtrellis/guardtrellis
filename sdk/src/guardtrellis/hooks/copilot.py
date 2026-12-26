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
- **After a tool runs**, ``modifiedResult`` replaces the result, redacted or with a notice
  for a block. Its ``resultType`` is always ``"success"``: Copilot honours a replacement
  only with that value ("failure" routes the result on to ``postToolUseFailure``), and the
  event's own value is never echoed. A warning goes in ``additionalContext``, which Copilot
  appends after the tool output (GitHub's Copilot CLI hooks reference, "postToolUse").

A crash or non-zero exit on ``preToolUse`` denies the call, but a timeout lets it through:
the hook's internal deadline answers before the ``timeoutSec`` that install writes.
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
    parse_json_text,
    reason,
    redaction_note,
    require,
    warning,
)

NAME = "copilot"
EVENTS = ("userPromptSubmitted", "preToolUse", "postToolUse")
VIEW_EVENT = "preToolUse:view"  # the file viewer's call, judged by its path (decision table)
# Events whose answer can replace the tool output (``modifiedResult``), applied on exit 0.
REPLACES_OUTPUT = frozenset({"postToolUse"})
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


def _key(event: str, payload: Mapping[str, Any] | None) -> str:
    """The file viewer's call is ``view`` in the camelCase format and ``Read`` in the
    snake_case one (captured, CLI 1.0.119); both name the file in ``path``. Either name
    counts in either format: the cloud agent's own payloads are not captured yet."""
    payload = payload or {}
    viewer = {"view", "Read"} & {
        name
        for name in (payload.get("toolName"), payload.get("tool_name"))
        if isinstance(name, str)
    }
    return VIEW_EVENT if event == "preToolUse" and viewer else event


def identify(payload: Mapping[str, Any], flag: str | None) -> str:
    named = _payload_event(payload)
    if flag is not None and named is not None and flag != named:
        raise BadEvent()
    event = flag or named
    if event is None:
        raise BadEvent()
    if event not in EVENTS:
        raise BadEvent("unknown_event")
    return _key(event, payload)


def hint(payload: Mapping[str, Any] | None, flag: str | None) -> str | None:
    if flag is not None:
        return _key(flag, payload)
    try:
        name = _payload_event(payload or {})
    except BadEvent:
        return None
    return None if name is None else _key(name, payload)


def unchecked(event: str | None, verdict: Verdict) -> dict[str, Any]:
    """Copilot's answer for an event that could not be read or parsed and that the policy
    does not block (``audit``): the warning after tool output, else nothing (prompts and
    tool calls cannot carry one)."""
    from ._base import unchecked_warning

    if verdict.action == "warn" and event == "postToolUse":
        return {"additionalContext": unchecked_warning(verdict, "this tool output")}
    return {}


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


def _modified(text: str) -> dict[str, Any]:
    # "success" whatever the event said: Copilot replaces the result only with that value,
    # and the event's value (unscanned) is never echoed (WS1.4b fuzzing and review, S3).
    return {"modifiedResult": {"resultType": "success", "textResultForLlm": text}}


def handle(ctx: Context, payload: Mapping[str, Any]) -> tuple[dict[str, Any], Verdict]:
    event = ctx.event
    if event == "userPromptSubmitted":
        return {}, check_text(ctx, require(payload, "prompt", str))

    if event in ("preToolUse", VIEW_EVENT):
        tool, arguments = _tool(payload)
        text = arguments if isinstance(arguments, str) else flatten(arguments)
        call = replace(ctx, event="preToolUse")
        verdict = combine(
            check_self(call, tool, arguments),
            check_reads(call, tool, arguments, event=VIEW_EVENT),
            check_text(call, text),
        )
        subject = "this tool call"
        if event == VIEW_EVENT:
            if not isinstance(arguments, dict):
                raise BadEvent()
            path = require(arguments, "path", str)
            verdict = combine(verdict, check_path(ctx, path, event=VIEW_EVENT))
            subject = "this file read"
        if verdict.blocked:
            return _deny(reason(verdict, subject), payload), verdict
        return {}, verdict

    if event == "postToolUse":
        _tool(payload)
        _, text = _result(payload)
        verdict = check_output(ctx, text)
        if verdict.redacted:
            note = redaction_note(verdict)
            return _modified(f"{verdict.replacement}\n\n[{note}]"), verdict
        if verdict.replaced:
            return _modified(notice(verdict)), verdict
        if verdict.action == "warn":
            return {"additionalContext": warning(verdict, "this tool output")}, verdict
        return {}, verdict

    raise BadEvent("unknown_event")


def fail_closed(
    event: str | None, message: str, payload: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Copilot's deny for an event that could not be decided; prompts cannot be stopped."""
    if event == "userPromptSubmitted":
        return {}
    if event == "postToolUse":
        return _modified(f"[GuardTrellis withheld this tool output: {message}]")
    return _deny(message, payload)


def fail_closed_either(message: str, payload: Mapping[str, Any] | None) -> dict[str, Any]:
    """For an event whose payload contradicts --event: an answer that denies the call and
    replaces the output, right with exit 0 whichever event it really is."""
    text = f"[GuardTrellis withheld this tool output: {message}]"
    return {**_deny(message, payload), **_modified(text)}
