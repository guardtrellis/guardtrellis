"""Each host's answer for an event GuardTrellis could not read or parse under a policy that
lets it through (``audit``): the exact warning where the event can carry one, the host's
plain allow or nothing where it cannot, and nothing for a verdict that is not a warning."""

from __future__ import annotations

import pytest

from guardtrellis.hooks import contract
from guardtrellis.hooks._base import Verdict

WARN = Verdict("warn", "block", (("event_bad_shape", 1),), classes=(("scan_error", 1),))
LOG = Verdict("log", "log", (("event_bad_shape", 1),), classes=(("scan_error", 1),))


def text(subject: str) -> str:
    return (
        f"GuardTrellis warning: it could not check {subject} (event_bad_shape (1)), and the "
        "policy in force lets it through unchecked."
    )


@pytest.mark.parametrize(
    ("host", "event", "expected"),
    [
        (
            "claude-code",
            "UserPromptSubmit",
            {
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": text("this prompt"),
                },
                "systemMessage": text("this prompt"),
            },
        ),
        (
            "claude-code",
            "PreToolUse:Read",
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": text("this file read"),
                },
                "systemMessage": text("this file read"),
            },
        ),
        (
            "claude-code",
            "PostToolUseFailure",
            {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUseFailure",
                    "additionalContext": text("this tool's error text"),
                },
                "systemMessage": text("this tool's error text"),
            },
        ),
        (
            "codex",
            "UserPromptSubmit",
            {
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": text("this prompt"),
                }
            },
        ),
        ("codex", "PreToolUse", {"systemMessage": text("this tool call")}),
        ("codex", "PreToolUse:view_image", {"systemMessage": text("this file read")}),
        ("codex", "PostToolUse", {"systemMessage": text("this tool output")}),
        ("copilot", "postToolUse", {"additionalContext": text("this tool output")}),
        (
            "cursor",
            "beforeShellExecution",
            {
                "permission": "allow",
                "user_message": text("this command"),
                "agent_message": text("this command"),
            },
        ),
        (
            "cursor",
            "beforeMCPExecution",
            {
                "permission": "allow",
                "user_message": text("this tool call"),
                "agent_message": text("this tool call"),
            },
        ),
        ("cursor", "postToolUse", {"additional_context": text("this tool output")}),
    ],
)
def test_an_unchecked_event_carries_the_exact_warning_the_host_shows(host, event, expected):
    assert contract(host).unchecked(event, WARN) == expected


@pytest.mark.parametrize(
    ("host", "event"),
    [
        ("claude-code", "UserPromptSubmit"),
        ("claude-code", "PostToolUse"),
        ("codex", "UserPromptSubmit"),
        ("codex", "PreToolUse"),
        ("codex", "PreToolUse:view_image"),
        ("codex", "PostToolUse"),
        ("copilot", "postToolUse"),
        ("cursor", "postToolUse"),
    ],
)
def test_a_verdict_that_is_not_a_warning_adds_nothing(host, event):
    assert contract(host).unchecked(event, LOG) == {}


@pytest.mark.parametrize(
    ("host", "event"),
    [
        ("claude-code", None),
        ("claude-code", "Stop"),
        ("codex", None),
        ("codex", "Stop"),
        ("copilot", None),
        ("copilot", "userPromptTransformed"),
        ("copilot", "preToolUse"),
        ("copilot", "preToolUse:view"),
    ],
)
def test_an_event_that_cannot_warn_gets_nothing(host, event):
    assert contract(host).unchecked(event, WARN) == {}


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        ("beforeSubmitPrompt", {"continue": True}),
        ("preToolUse", {"permission": "allow"}),
        ("beforeReadFile", {"permission": "allow"}),
        ("beforeTabFileRead", {"permission": "allow"}),
        ("afterShellExecution", {}),
        (None, {"continue": True, "permission": "allow"}),
    ],
)
def test_cursor_answers_an_unchecked_event_that_cannot_warn_with_its_plain_allow(event, expected):
    cursor = contract("cursor")
    assert cursor.unchecked(event, WARN) == expected
    assert cursor.unchecked(event, LOG) == expected


@pytest.mark.parametrize("event", ["beforeShellExecution", "beforeMCPExecution"])
def test_cursor_allows_an_unchecked_call_without_a_message_when_not_warning(event):
    assert contract("cursor").unchecked(event, LOG) == {"permission": "allow"}


def test_cursor_mcp_output_warns_like_tool_output():
    cursor = contract("cursor")
    assert cursor.unchecked(cursor.MCP_OUTPUT, WARN) == {
        "additional_context": text("this tool output")
    }
    assert cursor.unchecked(cursor.MCP_OUTPUT, LOG) == {}
