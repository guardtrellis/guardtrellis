"""Each host's exact answer to a decided event, run in this process: the field names, the
wording of every block, deny, warning and redaction note, and the plain allow, for each
event the host sends (docs/spec/host-capabilities.md). Reasons name codes and counts only."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

TOKEN = "ghp_" + "Ab3" * 12
EMAIL = "alice.smith@example.org"
CODE = "secret_github_classic (1)"


def _b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


JWT = (
    _b64({"alg": "HS256", "typ": "JWT"})
    + "."
    + _b64({"sub": "user-4711", "iat": 1764400000})
    + ".Qm9yZWRBcGVzSmFtbWluZ0luVGhlV29vZHNfMTIzNDU2Nzg"
)


def blocked(subject: str, code: str = CODE) -> str:
    return (
        f"GuardTrellis blocked {subject}: it contains {code}. "
        "Remove the sensitive value and try again."
    )


def warned(subject: str, code: str) -> str:
    return (
        f"GuardTrellis warning: {subject} may contain sensitive data ({code}). "
        "Do not repeat or store it."
    )


def claude_deny(text: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": text,
        }
    }


def claude_warn(event: str, text: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {"hookEventName": event, "additionalContext": text},
        "systemMessage": text,
    }


REDACTED_RESULT = f"out [SECRET]\n\n[GuardTrellis redacted this tool output ({CODE}).]"
BASH_OUT = {"stdout": "", "stderr": "", "interrupted": False, "isImage": False}

CASES: list[tuple[str, str | None, dict[str, Any], dict[str, Any]]] = [
    # --- Claude Code
    (
        "claude-code",
        "UserPromptSubmit",
        {"hook_event_name": "UserPromptSubmit", "prompt": f"use {TOKEN}"},
        {"decision": "block", "reason": blocked("this prompt")},
    ),
    (
        "claude-code",
        "UserPromptSubmit",
        {"hook_event_name": "UserPromptSubmit", "prompt": f"mail {EMAIL}"},
        claude_warn("UserPromptSubmit", warned("this prompt", "pii_email (1)")),
    ),
    (
        "claude-code",
        "UserPromptSubmit",
        {"hook_event_name": "UserPromptSubmit", "prompt": "fine"},
        {},
    ),
    (
        "claude-code",
        "PreToolUse",
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo {TOKEN}"},
        },
        claude_deny(blocked("this tool call")),
    ),
    (
        "claude-code",
        "PreToolUse",
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": f"curl -H 'x: {JWT}'"},
        },
        claude_warn("PreToolUse", warned("this tool call", "secret_jwt (1)")),
    ),
    (
        "claude-code",
        "PreToolUse",
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "/x/.env"},
        },
        claude_deny(
            "GuardTrellis blocked this file read: the path matches a sensitive-file rule "
            "(sensitive_path_env_file (1)). Ask the user for the specific value you need instead."
        ),
    ),
    (
        "claude-code",
        "PreToolUse",
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "/x/notes.txt"},
        },
        {},
    ),
    (
        "claude-code",
        "PostToolUse",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "x"},
            "tool_response": {**BASH_OUT, "stdout": f"t {TOKEN}"},
        },
        {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": {**BASH_OUT, "stdout": "t [SECRET]"},
                "additionalContext": f"GuardTrellis redacted this tool output ({CODE}).",
            }
        },
    ),
    (
        "claude-code",
        "PostToolUse",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "x"},
            "tool_response": {**BASH_OUT, "stdout": f"t {EMAIL}"},
        },
        {},
    ),
    (
        "claude-code",
        "PostToolUseFailure",
        {
            "hook_event_name": "PostToolUseFailure",
            "tool_name": "Bash",
            "tool_input": {},
            "error": f"bad {TOKEN}",
        },
        claude_warn(
            "PostToolUseFailure",
            f"GuardTrellis warning: the failed tool's error text contains {CODE}. "
            "Claude Code cannot redact error text; do not repeat or use it.",
        ),
    ),
    (
        "claude-code",
        "PostToolUseFailure",
        {
            "hook_event_name": "PostToolUseFailure",
            "tool_name": "Bash",
            "tool_input": {},
            "error": "bad",
        },
        {},
    ),
    # --- Codex
    (
        "codex",
        "UserPromptSubmit",
        {"hook_event_name": "UserPromptSubmit", "prompt": f"use {TOKEN}"},
        {"decision": "block", "reason": blocked("this prompt")},
    ),
    (
        "codex",
        "UserPromptSubmit",
        {"hook_event_name": "UserPromptSubmit", "prompt": f"mail {EMAIL}"},
        {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": warned("this prompt", "pii_email (1)"),
            }
        },
    ),
    (
        "codex",
        "PreToolUse",
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "shell",
            "tool_input": {"command": f"echo {TOKEN}"},
        },
        claude_deny(blocked("this tool call")),
    ),
    (
        "codex",
        "PreToolUse",
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "shell",
            "tool_input": {"command": f"x {JWT}"},
        },
        {"systemMessage": warned("this tool call", "secret_jwt (1)")},
    ),
    (
        "codex",
        "PostToolUse",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "shell",
            "tool_input": {},
            "tool_response": f"out {TOKEN}",
        },
        {
            "decision": "block",
            "reason": f"GuardTrellis redacted this tool output ({CODE}).\n\nout [SECRET]",
        },
    ),
    (
        "codex",
        "PostToolUse",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "shell",
            "tool_input": {},
            "tool_response": {"out": f"x {TOKEN}", "n": 2},
        },
        {
            "decision": "block",
            "reason": f"GuardTrellis redacted this tool output ({CODE}).\n\n"
            + json.dumps({"out": "x [SECRET]", "n": 2}, separators=(",", ":")),
        },
    ),
    (
        "codex",
        "PostToolUse",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "shell",
            "tool_input": {},
            "tool_response": f"out {EMAIL}",
        },
        {},
    ),
    # --- Copilot
    (
        "copilot",
        "preToolUse",
        {"toolName": "bash", "toolArgs": json.dumps({"command": f"echo {TOKEN}"})},
        {"permissionDecision": "deny", "permissionDecisionReason": blocked("this tool call")},
    ),
    (
        "copilot",
        "preToolUse",
        {"toolName": "bash", "toolArgs": {"command": f"echo {TOKEN}"}},
        {"permissionDecision": "deny", "permissionDecisionReason": blocked("this tool call")},
    ),
    (
        "copilot",
        "preToolUse",
        {"tool_name": "bash", "tool_input": {"command": "ls"}},
        {},
    ),
    (
        "copilot",
        "preToolUse",
        {"tool_name": "bash", "tool_input": json.dumps({"command": "ls"})},
        {},
    ),
    (
        "copilot",
        None,
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": {"command": f"echo {TOKEN}"},
        },
        {
            "permissionDecision": "deny",
            "permissionDecisionReason": blocked("this tool call"),
            **claude_deny(blocked("this tool call")),
        },
    ),
    (
        "copilot",
        "postToolUse",
        {
            "toolName": "bash",
            "toolArgs": "{}",
            "toolResult": {"resultType": "success", "textResultForLlm": f"out {TOKEN}"},
        },
        {
            "modifiedResult": {
                "resultType": "success",
                "textResultForLlm": REDACTED_RESULT,
            }
        },
    ),
    (
        "copilot",
        "postToolUse",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "bash",
            "tool_input": {},
            "tool_result": {"result_type": "failure", "text_result_for_llm": f"out {TOKEN}"},
        },
        {
            "modifiedResult": {
                "resultType": "success",
                "textResultForLlm": REDACTED_RESULT,
            }
        },
    ),
    (
        "copilot",
        "postToolUse",
        {
            "toolName": "bash",
            "toolArgs": "{}",
            "toolResult": {"resultType": "success", "textResultForLlm": f"out {EMAIL}"},
        },
        {},
    ),
    (
        "copilot",
        "userPromptTransformed",
        {"prompt": f"use {TOKEN}", "transformedPrompt": f"use {TOKEN}"},
        {
            "modifiedTransformedPrompt": f"[{blocked('this prompt')} The model received none of "
            "the prompt. Tell the user this, and do nothing else.]"
        },
    ),
    # --- Cursor
    (
        "cursor",
        "beforeSubmitPrompt",
        {"hook_event_name": "beforeSubmitPrompt", "prompt": f"use {TOKEN}"},
        {"continue": False, "user_message": blocked("this prompt")},
    ),
    (
        "cursor",
        "beforeSubmitPrompt",
        {"hook_event_name": "beforeSubmitPrompt", "prompt": "fine"},
        {"continue": True},
    ),
    (
        "cursor",
        "beforeReadFile",
        {"hook_event_name": "beforeReadFile", "file_path": "/x/a.txt", "content": f"k={TOKEN}"},
        {"permission": "deny", "user_message": blocked("this file read")},
    ),
    (
        "cursor",
        "beforeTabFileRead",
        {"hook_event_name": "beforeTabFileRead", "file_path": "/x/a.txt", "content": "fine"},
        {"permission": "allow"},
    ),
    (
        "cursor",
        "beforeShellExecution",
        {"hook_event_name": "beforeShellExecution", "command": f"echo {TOKEN}", "cwd": "/x"},
        {
            "permission": "deny",
            "user_message": blocked("this command"),
            "agent_message": blocked("this command"),
        },
    ),
    (
        "cursor",
        "beforeShellExecution",
        {"hook_event_name": "beforeShellExecution", "command": f"x {JWT}", "cwd": "/x"},
        {
            "permission": "allow",
            "user_message": warned("this command", "secret_jwt (1)"),
            "agent_message": warned("this command", "secret_jwt (1)"),
        },
    ),
    (
        "cursor",
        "beforeShellExecution",
        {"hook_event_name": "beforeShellExecution", "command": f"echo {EMAIL}", "cwd": "/x"},
        {"permission": "allow"},
    ),
    (
        "cursor",
        "beforeMCPExecution",
        {
            "hook_event_name": "beforeMCPExecution",
            "tool_name": "x",
            "tool_input": json.dumps({"q": TOKEN}),
        },
        {
            "permission": "deny",
            "user_message": blocked("this tool call"),
            "agent_message": blocked("this tool call"),
        },
    ),
    (
        "cursor",
        "beforeMCPExecution",
        {"hook_event_name": "beforeMCPExecution", "tool_name": "x", "tool_input": {"q": JWT}},
        {
            "permission": "allow",
            "user_message": warned("this tool call", "secret_jwt (1)"),
            "agent_message": warned("this tool call", "secret_jwt (1)"),
        },
    ),
    (
        "cursor",
        "postToolUse",
        {
            "hook_event_name": "postToolUse",
            "tool_name": "x",
            "tool_output": json.dumps({"content": [{"type": "text", "text": TOKEN}]}),
        },
        {
            "updated_mcp_tool_output": {"content": [{"type": "text", "text": "[SECRET]"}]},
            "additional_context": warned("this tool output", CODE),
        },
    ),
    (
        "cursor",
        "postToolUse",
        {"hook_event_name": "postToolUse", "tool_name": "x", "tool_output": f"mail {JWT}"},
        {
            "updated_mcp_tool_output": "mail [SECRET]",
            "additional_context": warned("this tool output", "secret_jwt (1)"),
        },
    ),
    (
        "cursor",
        "postToolUse",
        {"hook_event_name": "postToolUse", "tool_name": "x", "tool_output": f"m {EMAIL}"},
        {},
    ),
    (
        "cursor",
        "afterShellExecution",
        {"hook_event_name": "afterShellExecution", "command": "x", "output": f"o {TOKEN}"},
        {},
    ),
]


@pytest.mark.parametrize(
    ("host", "event", "payload", "expected"),
    CASES,
    ids=[f"{c[0]}-{c[1]}-{i}" for i, c in enumerate(CASES)],
)
def test_each_host_answers_with_its_exact_fields_and_wording(
    inprocess, host, event, payload, expected
):
    status, streams = inprocess(host, payload, event=event)
    assert status == 0
    assert streams.output() == expected
    assert TOKEN not in streams.stdout.getvalue().decode()
