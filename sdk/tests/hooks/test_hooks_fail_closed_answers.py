"""Each host's exact answer for an event GuardTrellis could not decide (``fail_closed``):
the field names and values that host reads as a block, deny or withheld output, for every
event and for payloads that are missing or malformed. Answering must itself never fail."""

from __future__ import annotations

import json
from typing import Any

import pytest

from guardtrellis.hooks import contract

MSG = "GuardTrellis could not check this event (event_bad_shape (1)), so it was blocked."
WITHHELD = f"[GuardTrellis withheld this tool output: {MSG}]"
BASH = {"stdout": "a", "stderr": "b", "interrupted": False, "isImage": False}

# Payloads no answer may trip over: missing, empty, and every field of the wrong type.
MALFORMED: list[Any] = [
    None,
    {},
    {"tool_name": None},
    {"tool_name": 5},
    {"tool_name": ["Read"]},
    {"tool_name": {"x": 1}},
    {"tool_response": None},
    {"tool_output": 7},
    {"tool_output": ["x"]},
    {"tool_output": "{not json"},
    {"hook_event_name": ["x"]},
]


def claude_deny(text: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": text,
        }
    }


# --- Claude Code --------------------------------------------------------------------------


@pytest.mark.parametrize("event", ["PreToolUse", "PreToolUse:Read"])
def test_claude_code_denies_a_tool_call_or_file_read(event):
    assert contract("claude-code").fail_closed(event, MSG, {"tool_name": "Read"}) == claude_deny(
        MSG
    )


@pytest.mark.parametrize("event", [None, "UserPromptSubmit", "Stop"])
def test_claude_code_blocks_a_prompt_or_an_unknown_event(event):
    assert contract("claude-code").fail_closed(event, MSG, None) == {
        "decision": "block",
        "reason": MSG,
    }


def test_claude_code_can_only_warn_after_a_failed_tool():
    assert contract("claude-code").fail_closed("PostToolUseFailure", MSG, {}) == {
        "hookSpecificOutput": {"hookEventName": "PostToolUseFailure", "additionalContext": MSG},
        "systemMessage": MSG,
    }


def test_claude_code_withholds_tool_output_in_its_own_shape():
    payload = {"tool_name": "Bash", "tool_response": BASH}
    assert contract("claude-code").fail_closed("PostToolUse", MSG, payload) == {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": {
                "stdout": WITHHELD,
                "stderr": "",
                "interrupted": False,
                "isImage": False,
            },
            "additionalContext": MSG,
        }
    }


@pytest.mark.parametrize(
    ("tool", "expected"),
    [
        (
            "Read",
            {
                "type": "text",
                "file": {
                    "filePath": "",
                    "content": WITHHELD,
                    "numLines": 1,
                    "startLine": 1,
                    "totalLines": 1,
                },
            },
        ),
        ("Bash", {"stdout": WITHHELD, "stderr": "", "interrupted": False, "isImage": False}),
        ("mcp__server__tool", WITHHELD),
    ],
)
def test_without_the_output_claude_code_withholds_in_the_tools_known_shape(tool, expected):
    answer = contract("claude-code").fail_closed("PostToolUse", MSG, {"tool_name": tool})
    assert answer["hookSpecificOutput"]["updatedToolOutput"] == expected
    assert answer["hookSpecificOutput"]["additionalContext"] == MSG


@pytest.mark.parametrize("tool", [None, 5, ["Read"], {"Read": 1}])
def test_a_tool_name_that_is_not_text_gets_the_plain_notice(tool):
    answer = contract("claude-code").fail_closed("PostToolUse", MSG, {"tool_name": tool})
    assert answer["hookSpecificOutput"]["updatedToolOutput"] == WITHHELD


# --- Codex --------------------------------------------------------------------------------


@pytest.mark.parametrize("event", ["PreToolUse", "PreToolUse:view_image"])
def test_codex_denies_a_tool_call(event):
    assert contract("codex").fail_closed(event, MSG, {}) == claude_deny(MSG)


def test_codex_replaces_tool_output_with_the_notice_as_the_block_reason():
    assert contract("codex").fail_closed("PostToolUse", MSG, {"tool_response": "x"}) == {
        "decision": "block",
        "reason": WITHHELD,
    }


@pytest.mark.parametrize("event", [None, "UserPromptSubmit", "Stop"])
def test_codex_blocks_a_prompt_or_an_unknown_event(event):
    assert contract("codex").fail_closed(event, MSG, None) == {"decision": "block", "reason": MSG}


# --- Copilot ------------------------------------------------------------------------------

COPILOT_DENY = {"permissionDecision": "deny", "permissionDecisionReason": MSG}
COPILOT_WITHHELD = {"modifiedResult": {"resultType": "success", "textResultForLlm": WITHHELD}}
SNAKE = {"hook_event_name": "PreToolUse", "tool_name": "bash"}
CAMEL = {"toolName": "bash", "toolArgs": "{}"}


@pytest.mark.parametrize("payload", [None, CAMEL, {}])
def test_copilot_denies_a_camel_case_or_unread_tool_call(payload):
    copilot = contract("copilot")
    assert copilot.fail_closed("preToolUse", MSG, payload) == COPILOT_DENY
    assert copilot.fail_closed(None, MSG, payload) == COPILOT_DENY


def test_copilot_denies_a_snake_case_tool_call_in_both_forms():
    assert contract("copilot").fail_closed("preToolUse", MSG, SNAKE) == {
        **COPILOT_DENY,
        **claude_deny(MSG),
    }


def test_copilot_replaces_tool_output_and_the_prompt():
    copilot = contract("copilot")
    assert copilot.fail_closed("postToolUse", MSG, CAMEL) == COPILOT_WITHHELD
    withheld = copilot.fail_closed("userPromptTransformed", MSG, CAMEL)
    assert list(withheld) == ["modifiedTransformedPrompt"]
    assert withheld["modifiedTransformedPrompt"].startswith(
        f"[GuardTrellis blocked this prompt: {MSG}"
    )


@pytest.mark.parametrize(
    ("payload", "deny"), [(CAMEL, COPILOT_DENY), (SNAKE, {**COPILOT_DENY, **claude_deny(MSG)})]
)
def test_copilot_answer_for_either_event_denies_and_replaces(payload, deny):
    assert contract("copilot").fail_closed_either(MSG, payload) == {**deny, **COPILOT_WITHHELD}


# --- Cursor -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        ("beforeSubmitPrompt", {"continue": False, "user_message": MSG}),
        ("preToolUse", {"permission": "deny", "user_message": MSG}),
        ("beforeReadFile", {"permission": "deny", "user_message": MSG}),
        ("beforeTabFileRead", {"permission": "deny", "user_message": MSG}),
        ("beforeShellExecution", {"permission": "deny", "user_message": MSG, "agent_message": MSG}),
        ("beforeMCPExecution", {"permission": "deny", "user_message": MSG, "agent_message": MSG}),
        ("postToolUse", {}),
        ("afterShellExecution", {}),
        (None, {"continue": False, "permission": "deny", "user_message": MSG}),
    ],
)
def test_cursor_blocks_each_event_with_its_documented_fields(event, expected):
    assert contract("cursor").fail_closed(event, MSG, {}) == expected


def test_cursor_withholds_mcp_output_in_its_shape_and_says_why():
    cursor = contract("cursor")
    output = json.dumps(
        {"content": [{"type": "text", "text": "ghp_" + "a" * 36}], "isError": False}
    )
    assert cursor.fail_closed(cursor.MCP_OUTPUT, MSG, {"tool_output": output}) == {
        "updated_mcp_tool_output": {
            "content": [{"type": "text", "text": WITHHELD}],
            "isError": False,
        },
        "additional_context": MSG,
    }


@pytest.mark.parametrize("payload", [None, {}, {"tool_output": 7}, {"tool_output": "plain text"}])
def test_cursor_withholds_mcp_output_it_cannot_read_as_the_notice(payload):
    cursor = contract("cursor")
    assert cursor.fail_closed(cursor.MCP_OUTPUT, MSG, payload) == {
        "updated_mcp_tool_output": WITHHELD,
        "additional_context": MSG,
    }


# --- Every host, every event, any payload -------------------------------------------------

EVENTS = {
    "claude-code": [
        None,
        "UserPromptSubmit",
        "PreToolUse",
        "PreToolUse:Read",
        "PostToolUse",
        "PostToolUseFailure",
    ],
    "codex": [None, "UserPromptSubmit", "PreToolUse", "PreToolUse:view_image", "PostToolUse"],
    "copilot": [None, "userPromptTransformed", "preToolUse", "postToolUse"],
    "cursor": [
        None,
        "beforeSubmitPrompt",
        "preToolUse",
        "beforeReadFile",
        "beforeShellExecution",
        "beforeMCPExecution",
        "postToolUse:mcp",
        "postToolUse",
        "afterShellExecution",
    ],
}


@pytest.mark.parametrize("host", sorted(EVENTS))
def test_answering_never_fails_and_never_echoes_the_payload(host):
    module = contract(host)
    for event in EVENTS[host]:
        for payload in MALFORMED:
            answer = module.fail_closed(event, MSG, payload)
            text = json.dumps(answer)
            assert "{not json" not in text and "plain" not in text
            assert isinstance(answer, dict)
