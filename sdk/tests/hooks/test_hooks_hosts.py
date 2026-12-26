"""Codex, Copilot and Cursor hook contracts, each in its host's own response format."""

from __future__ import annotations

import json
import random
import string
from typing import Any

import pytest
from hookutil import all_fixtures, audit_log, load_fixture

from guardtrellis import engine
from guardtrellis.hooks import _base, codex, copilot
from guardtrellis.models import Decision, DecisionAction


def secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def base(relative: str, **changes: Any) -> dict[str, Any]:
    return {**load_fixture(relative)["payload"], **changes}


def clean(proc: Any, token: str) -> dict[str, Any]:
    assert proc.returncode == 0, proc.stderr
    assert token not in (proc.stdout + proc.stderr).decode()
    lines = proc.stdout.decode().splitlines()
    assert len(lines) == 1
    out: dict[str, Any] = json.loads(lines[0])
    return out


EXPECTED_ALLOW = {
    "codex": {},
    "copilot": {},
    "cursor": {
        "beforeSubmitPrompt": {"continue": True},
        "preToolUse": {"permission": "allow"},
        "beforeReadFile": {"permission": "allow"},
        "beforeTabFileRead": {"permission": "allow"},
        "beforeShellExecution": {"permission": "allow"},
        "beforeMCPExecution": {"permission": "allow"},
    },
}


@pytest.mark.parametrize(
    "path",
    [p for p in all_fixtures() if p.parent.name != "claude-code"],
    ids=lambda p: f"{p.parent.name}/{p.stem}",
)
def test_every_golden_gets_the_hosts_allow(run_hook, path):
    fixture = json.loads(path.read_text())
    host, event = fixture["host"], fixture["event"]
    flag = event.split(":")[0] if host == "copilot" else None
    out = clean(run_hook(host, fixture["payload"], event=flag), "ghp_")
    expected = EXPECTED_ALLOW[host]
    assert out == expected.get(event, {})


# --- Codex ------------------------------------------------------------------------------


@pytest.mark.parametrize("policy", ["agent-default", "privacy", "secrets", "audit"])
def test_codex_checks_image_paths_before_reading(run_hook, policy, env):
    path = "/project/.azure/hidden-sample.png"
    event = base("codex/PreToolUse__view_image.json", tool_input={"path": path})
    answer = clean(run_hook("codex", event, "--policy", policy, event="PreToolUse"), path)
    if policy == "audit":
        message = answer["systemMessage"]
        assert "hookSpecificOutput" not in answer
    else:
        specific = answer["hookSpecificOutput"]
        assert (
            specific["hookEventName"] == "PreToolUse" and specific["permissionDecision"] == "deny"
        )
        message = specific["permissionDecisionReason"]
    assert "sensitive_path_cloud_credentials" in message and "hidden-sample" not in message
    log = audit_log(env).read_text()
    assert "hidden-sample" not in log
    assert json.loads(log.splitlines()[-1])["kind"] == "file_read_pre"


@pytest.mark.parametrize("arguments", [{}, {"path": []}, {"path": " "}, {"path": "x\0y"}])
def test_codex_image_requires_a_path(run_hook, arguments):
    event = base("codex/PreToolUse__view_image.json", tool_input=arguments)
    result = run_hook("codex", event, event="PreToolUse")
    assert result.returncode == 2
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_codex_checks_image_symlinks_against_the_event_directory(run_hook, tmp_path):
    target = tmp_path / ".azure" / "file.png"
    target.parent.mkdir()
    target.write_bytes(b"synthetic")
    (tmp_path / "alias.png").symlink_to(target)
    event = base(
        "codex/PreToolUse__view_image.json", cwd=str(tmp_path), tool_input={"path": "alias.png"}
    )
    answer = clean(run_hook("codex", event), "alias.png")
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_codex_image_arguments_still_get_the_tool_argument_scan(run_hook):
    token = secret()
    event = base(
        "codex/PreToolUse__view_image.json", tool_input={"path": "picture.png", "caption": token}
    )
    answer = clean(run_hook("codex", event), token)
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "secret_github_classic" in answer["hookSpecificOutput"]["permissionDecisionReason"]


def test_codex_prompt_and_tool_call_with_a_secret_are_blocked(run_hook):
    token = secret()
    out = clean(run_hook("codex", base("codex/UserPromptSubmit.json", prompt=token)), token)
    assert out["decision"] == "block" and "secret_github_classic (1)" in out["reason"]
    event = base("codex/PreToolUse.json", tool_input={"command": f"git push https://{token}@x"})
    out = clean(run_hook("codex", event), token)["hookSpecificOutput"]
    assert out == {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": out["permissionDecisionReason"],
    }


@pytest.mark.parametrize(
    "response",
    ["export TOKEN={t}\nok", {"stdout": "TOKEN={t}", "exit_code": 0}],
    ids=["text", "object"],
)
def test_codex_redacts_output_by_blocking_with_the_redacted_copy(run_hook, response):
    token = secret()
    filled = json.loads(json.dumps(response).replace("{t}", token))
    out = clean(run_hook("codex", base("codex/PostToolUse.json", tool_response=filled)), token)
    assert out["decision"] == "block"
    assert "GuardTrellis redacted this tool output (secret_github_classic (1))" in out["reason"]
    assert "[SECRET]" in out["reason"]
    if isinstance(filled, str):
        assert out["reason"].endswith("export TOKEN=[SECRET]\nok")
    else:
        assert json.loads(out["reason"].split("\n\n", 1)[1]) == {
            "stdout": "TOKEN=[SECRET]",
            "exit_code": 0,
        }


def _scan_error(*_: Any, **__: Any) -> Decision:
    return Decision(
        DecisionAction.BLOCK,
        DecisionAction.BLOCK,
        "agent-default",
        "tool_output",
        classes=(("scan_error", 1),),
    )


def test_codex_output_that_cannot_be_checked_is_withheld():
    ctx = _base.Context(
        "codex", "PostToolUse", "agent-default", _scan_error, str, redact_via="block_with_reason"
    )
    response, verdict = codex.handle(ctx, base("codex/PostToolUse.json"))
    assert verdict.blocked and not verdict.redacted
    assert response["decision"] == "block"
    assert response["reason"].startswith("[GuardTrellis withheld this tool output")
    assert "total 0" not in response["reason"]


# --- Copilot ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fixture,arguments",
    [
        ("copilot/preToolUse.json", lambda t: {"toolArgs": json.dumps({"command": f"echo {t}"})}),
        ("copilot/preToolUse.json", lambda t: {"toolArgs": {"command": f"echo {t}"}}),
        ("copilot/preToolUse.json", lambda t: {"toolArgs": f"not json {t}"}),
        ("copilot/preToolUse.snake_case.json", lambda t: {"tool_input": {"command": t}}),
        ("copilot/preToolUse.snake_case.json", lambda t: {"tool_input": json.dumps({"c": t})}),
    ],
    ids=["camel-string", "camel-object", "camel-text", "snake-object", "snake-string"],
)
def test_copilot_tool_arguments_with_a_secret_are_denied(run_hook, fixture, arguments):
    token = secret()
    event = base(fixture, **arguments(token))
    out = clean(run_hook("copilot", event, event="preToolUse"), token)
    assert out["permissionDecision"] == "deny"
    assert "secret_github_classic" in out["permissionDecisionReason"]
    if "snake" in fixture:
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    else:
        assert "hookSpecificOutput" not in out


def test_copilot_event_comes_from_the_flag_or_the_snake_case_name(run_hook):
    proc = run_hook("copilot", base("copilot/preToolUse.snake_case.json"))
    assert clean(proc, "ghp_") == {}
    mismatch = run_hook("copilot", base("copilot/preToolUse.snake_case.json"), event="postToolUse")
    # Review 2 (N4): which event it is cannot be told, so the answer denies the call and
    # replaces the output, and is safe with exit 0 either way.
    either = json.loads(mismatch.stdout)
    assert mismatch.returncode == 0
    assert either["permissionDecision"] == "deny" and "modifiedResult" in either
    reverse = run_hook("copilot", base("copilot/postToolUse.snake_case.json"), event="preToolUse")
    either = json.loads(reverse.stdout)
    assert reverse.returncode == 0
    assert either["permissionDecision"] == "deny" and "modifiedResult" in either
    camel_without_flag = run_hook("copilot", base("copilot/preToolUse.json"))
    assert camel_without_flag.returncode == 2
    assert json.loads(camel_without_flag.stdout)["permissionDecision"] == "deny"


def _replaced(host: str, out: dict[str, Any]) -> str:
    """The text that replaces the tool output in ``host``'s answer."""
    if host == "claude-code":
        return json.dumps(out["hookSpecificOutput"]["updatedToolOutput"])
    if host == "codex":
        assert out["decision"] == "block"
        return str(out["reason"])
    if host == "copilot":
        return json.dumps(out["modifiedResult"])
    return json.dumps(out["updated_mcp_tool_output"])


# A post-tool event (the --event install wrote), its fixture with a credential in the output,
# and another event of the host that the payload names instead.
CONTRADICTED_POST = [
    ("claude-code", "PostToolUse", "UserPromptSubmit"),
    ("claude-code", "PostToolUse", "PreToolUse"),
    ("codex", "PostToolUse", "PreToolUse"),
    ("codex", "PostToolUse", "UserPromptSubmit"),
    ("copilot", "postToolUse", "preToolUse"),
    ("cursor", "postToolUse", "beforeSubmitPrompt"),
    ("cursor", "postToolUse", "beforeShellExecution"),
]


def _with_output(host: str, token: str, named: str) -> dict[str, Any]:
    if host == "claude-code":
        event = base("claude-code/PostToolUse.json")
        event["tool_response"] = {"filePath": f"/p/{token}", "type": "create"}
    elif host == "codex":
        event = base("codex/PostToolUse.json", tool_response=f"ls {token}")
    elif host == "copilot":
        event = base("copilot/postToolUse.snake_case.json")
        event["tool_result"] = {"result_type": "success", "text_result_for_llm": token}
    else:
        event = base("cursor/postToolUse__mcp.json", tool_output=json.dumps({"content": token}))
    return {**event, "hook_event_name": named}


@pytest.mark.parametrize("host,flag,named", CONTRADICTED_POST)
def test_a_post_tool_event_its_payload_contradicts_exits_0_with_the_replacement(
    run_hook, host, flag, named
):
    """int-fix 5 (E2E bad-shape): the answer replaces the tool output for --event, so it
    must exit 0; on exit 2 hosts ignore stdout and the original output reached the model."""
    token = secret()
    proc = run_hook(host, _with_output(host, token, named), event=flag)
    out = clean(proc, token)
    assert "GuardTrellis withheld this tool output" in _replaced(host, out)
    assert b"event_bad_shape" in proc.stderr


# The other way round: a pre-tool --event that the payload contradicts still exits 2 with
# the deny. Copilot's either-answer also denies; it exits 0 only when one of the two events
# takes an output replacement (above), and 2 otherwise (full E2E tier, cloud bad-shape).
CONTRADICTED_PRE = [
    ("claude-code", "claude-code/PreToolUse.json", "PreToolUse", "PostToolUse"),
    ("codex", "codex/PreToolUse.json", "PreToolUse", "PostToolUse"),
    ("cursor", "cursor/beforeShellExecution.json", "beforeShellExecution", "postToolUse"),
    ("copilot", "copilot/preToolUse.snake_case.json", "preToolUse", "UserPromptSubmit"),
]


@pytest.mark.parametrize("host,fixture,flag,named", CONTRADICTED_PRE)
def test_a_pre_tool_event_its_payload_contradicts_still_exits_2_with_the_deny(
    run_hook, host, fixture, flag, named
):
    proc = run_hook(host, base(fixture, hook_event_name=named), event=flag)
    out = json.loads(proc.stdout)
    assert proc.returncode == 2, proc.stderr
    denied = (out.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny"
    assert denied or out.get("permission") == "deny" or out.get("permissionDecision") == "deny", out


@pytest.mark.parametrize(
    "fixture,result_key,type_key,text_key",
    [
        ("copilot/postToolUse.json", "toolResult", "resultType", "textResultForLlm"),
        (
            "copilot/postToolUse.snake_case.json",
            "tool_result",
            "result_type",
            "text_result_for_llm",
        ),
    ],
)
def test_copilot_output_is_redacted_through_modified_result(
    run_hook, fixture, result_key, type_key, text_key
):
    token = secret()
    event = base(fixture, **{result_key: {type_key: "success", text_key: f"key={token} ok"}})
    out = clean(run_hook("copilot", event, event="postToolUse"), token)
    modified = out["modifiedResult"]
    assert modified["resultType"] == "success"
    assert modified["textResultForLlm"].startswith("key=[SECRET] ok")
    assert "secret_github_classic" in modified["textResultForLlm"]


def test_a_copilot_prompt_with_a_secret_is_replaced_by_a_notice(run_hook, env):
    token = secret()
    event = base(
        "copilot/captured-1.0.119-userPromptTransformed.json",
        prompt=f"use {token}",
        transformedPrompt=f"<current_datetime>now</current_datetime>\n\nuse {token}",
    )
    assert clean(run_hook("copilot", event, event="userPromptTransformed"), token) == {
        "modifiedTransformedPrompt": "[GuardTrellis blocked this prompt: it contains "
        "secret_github_classic (1). Remove the sensitive value and try again. The model "
        "received none of the prompt. Tell the user this, and do nothing else.]"
    }
    assert json.loads(audit_log(env).read_text().splitlines()[-1])["action"] == "block"
    harmless = base("copilot/captured-1.0.119-userPromptTransformed.json")
    assert clean(run_hook("copilot", harmless, event="userPromptTransformed"), token) == {}


def test_a_copilot_prompt_is_judged_by_what_the_model_would_receive(run_hook):
    # Copilot adds context to what was typed: a secret in that part counts as well.
    token = secret()
    event = base("copilot/userPromptTransformed.json", transformedPrompt=f"context {token}")
    out = clean(run_hook("copilot", event, event="userPromptTransformed"), token)
    assert "secret_github_classic" in out["modifiedTransformedPrompt"]
    del event["transformedPrompt"]
    broken = run_hook("copilot", event, event="userPromptTransformed")
    assert broken.returncode == 0  # Copilot applies the replacement on exit 0 only
    assert json.loads(broken.stdout)["modifiedTransformedPrompt"].startswith("[GuardTrellis")


PROMPT_EVENTS = {
    "claude-code": ("claude-code/UserPromptSubmit.json", None),
    "codex": ("codex/UserPromptSubmit.json", None),
    "cursor": ("cursor/beforeSubmitPrompt.json", None),
    "copilot": ("copilot/userPromptTransformed.json", "userPromptTransformed"),
}
# Personal data in a prompt, per policy and host (decision-table.json, fitted to each host):
# privacy blocks on every host; Copilot's and Cursor's prompt hooks cannot warn.
PROMPT_PII = {
    "agent-default": {"claude-code": "warn", "codex": "warn", "cursor": "log", "copilot": "log"},
    "secrets": dict.fromkeys(PROMPT_EVENTS, "allow"),
    "privacy": {"claude-code": "block", "codex": "block", "cursor": "block", "copilot": "block"},
    "audit": {"claude-code": "warn", "codex": "warn", "cursor": "log", "copilot": "log"},
}


@pytest.mark.parametrize("host", PROMPT_EVENTS)
@pytest.mark.parametrize("policy", PROMPT_PII)
def test_personal_data_in_a_prompt_gets_each_policys_action(run_hook, env, host, policy):
    # Acceptance A03: privacy blocks a prompt with personal data on every host that can
    # block one, so nothing reaches the model; the other three policies are the controls.
    email = f"jane.{random.SystemRandom().randrange(10**8)}@example.com"
    fixture, flag = PROMPT_EVENTS[host]
    text = f"mail {email} the report"
    event = base(fixture, **{"transformedPrompt" if host == "copilot" else "prompt": text})
    out = clean(run_hook(host, event, "--policy", policy, event=flag), email)
    expected = PROMPT_PII[policy][host]
    blocked = (
        out.get("decision") == "block"
        or out.get("continue") is False
        or "modifiedTransformedPrompt" in out
    )
    assert blocked == (expected == "block"), out
    assert ("pii_email" in json.dumps(out)) == (expected in ("block", "warn")), out
    log = audit_log(env)
    record = json.loads(log.read_text().splitlines()[-1])
    assert (record["policy"], record["action"]) == (policy, expected)


def test_copilot_keeps_the_requested_prompt_warning_and_reports_the_log():
    def decided(policy: str) -> tuple[DecisionAction, DecisionAction]:
        text, event = "mail jane@example.com", "userPromptTransformed"
        decision = engine.decide(text, policy=policy, host="copilot", event=event)
        return decision.wanted, decision.action

    assert decided("agent-default") == (DecisionAction.WARN, DecisionAction.LOG)
    assert decided("privacy") == (DecisionAction.BLOCK, DecisionAction.BLOCK)


def test_copilot_output_warnings_never_resend_the_original_text():
    def warn(*_: Any, **__: Any) -> Decision:
        return Decision(
            DecisionAction.WARN,
            DecisionAction.WARN,
            "audit",
            "tool_output",
            classes=(("secret", 1),),
        )

    ctx = _base.Context("copilot", "postToolUse", "audit", warn, str)
    event = base("copilot/postToolUse.json")
    response, verdict = copilot.handle(ctx, event)
    # Copilot appends additionalContext after the tool output (GitHub's CLI hooks reference,
    # "postToolUse"), so the warning is delivered, naming codes only (e2e E3).
    assert verdict.action == "warn" and list(response) == ["additionalContext"]
    assert response["additionalContext"].startswith("GuardTrellis warning:")
    assert event["toolResult"]["textResultForLlm"] not in response["additionalContext"]


# --- Cursor -----------------------------------------------------------------------------


@pytest.mark.parametrize("policy", ["agent-default", "privacy", "secrets", "audit"])
def test_cursor_read_checks_the_path_before_content(run_hook, env, policy):
    path = "/project/mark-private/../.env"
    event = base("cursor/preToolUse.json", tool_input={"file_path": path})
    result = run_hook("cursor", event, "--policy", policy, event="preToolUse")
    answer = clean(result, "mark-private")
    if policy == "audit":
        assert answer == {"permission": "allow"}
    else:
        assert answer["permission"] == "deny"
        assert "sensitive_path_env_file" in answer["user_message"]
    log = audit_log(env).read_text()
    assert "mark-private" not in log
    record = json.loads(log.splitlines()[-1])
    assert record["kind"] == "file_read_pre"
    assert record["action"] == ("log" if policy == "audit" else "block")


@pytest.mark.parametrize(
    "tool_input", [{}, {"file_path": None}, {"file_path": " "}, {"file_path": "x\0y"}]
)
def test_cursor_read_requires_a_usable_path(run_hook, tool_input):
    event = base("cursor/preToolUse.json", tool_input=tool_input)
    result = run_hook("cursor", event)
    assert result.returncode == 2 and json.loads(result.stdout)["permission"] == "deny"


def test_cursor_read_checks_symlinks_and_ambiguous_workspace_roots(run_hook, tmp_path):
    link = tmp_path / "notes.txt"
    (tmp_path / ".env").write_text("synthetic")
    link.symlink_to(tmp_path / ".env")
    event = base(
        "cursor/preToolUse.json",
        workspace_roots=[str(tmp_path)],
        tool_input={"file_path": link.name},
    )
    assert clean(run_hook("cursor", event), link.name)["permission"] == "deny"
    event["workspace_roots"].insert(0, str(tmp_path / "other"))
    result = run_hook("cursor", event)
    assert result.returncode == 2 and json.loads(result.stdout)["permission"] == "deny"


def test_cursor_pre_tool_does_not_grant_permissions_to_other_tools(run_hook):
    event = base("cursor/preToolUse.json", tool_name="Shell", tool_input={"command": "pwd"})
    assert clean(run_hook("cursor", event), "pwd") == {}


def test_cursor_blocks_prompts_reads_shell_and_mcp_calls_with_a_secret(run_hook):
    token = secret()
    cases = [
        ("cursor/beforeSubmitPrompt.json", {"prompt": f"use {token}"}),
        ("cursor/beforeReadFile.json", {"content": f"TOKEN={token}\n"}),
        ("cursor/beforeTabFileRead.json", {"content": f"const t = '{token}'"}),
        ("cursor/beforeShellExecution.json", {"command": f"echo {token}"}),
        ("cursor/beforeMCPExecution.json", {"tool_input": json.dumps({"token": token})}),
    ]
    for fixture, change in cases:
        out = clean(run_hook("cursor", base(fixture, **change)), token)
        if "Prompt" in fixture:
            assert out["continue"] is False and "secret_github_classic" in out["user_message"]
        else:
            assert out["permission"] == "deny", fixture
            assert "secret_github_classic" in out["user_message"]
        if "Execution" in fixture:
            assert out["agent_message"] == out["user_message"]


def test_cursor_decides_every_output_as_mcp_output_but_not_shell_output(run_hook):
    token = secret()
    mcp = base("cursor/postToolUse__mcp.json", tool_output=json.dumps({"content": token, "n": 1}))
    out = clean(run_hook("cursor", mcp), token)
    assert out["updated_mcp_tool_output"] == {"content": "[SECRET]", "n": 1}
    assert "secret_github_classic" in out["additional_context"]  # e2e E3
    # Review 1 (S3): MCP-ness is not documented, so a built-in tool's output is redacted
    # too; Cursor ignores the replacement for its own tools.
    shell = base("cursor/postToolUse.json", tool_output=json.dumps({"stdout": token}))
    out = clean(run_hook("cursor", shell), token)
    assert out["updated_mcp_tool_output"] == {"stdout": "[SECRET]"}
    assert "secret_github_classic" in out["additional_context"]  # e2e E3
    after = base("cursor/afterShellExecution.json", output=f"{token}\n")
    assert clean(run_hook("cursor", after), token) == {}


def test_cursor_mcp_output_that_is_not_json_is_redacted_as_text(run_hook):
    token = secret()
    mcp = base("cursor/postToolUse__mcp.json", tool_output=f"plain {token}")
    out = clean(run_hook("cursor", mcp), token)
    assert out["updated_mcp_tool_output"] == "plain [SECRET]"
    assert "secret_github_classic" in out["additional_context"]  # e2e E3


@pytest.mark.parametrize("tool", ["mcp__fs__read", "MCP:read", "read_file"])
def test_cursor_output_is_mcp_output_whatever_the_tool_name(run_hook, tool):
    token = secret()
    event = base("cursor/postToolUse__mcp.json", tool_name=tool, tool_output=json.dumps([token]))
    out = clean(run_hook("cursor", event), token)
    assert out["updated_mcp_tool_output"] == ["[SECRET]"]
    assert "secret_github_classic" in out["additional_context"]  # e2e E3


@pytest.mark.parametrize("tool", ["Shell", "MCP:read_file"])
@pytest.mark.parametrize("policy", ["agent-default", "audit"])
def test_cursor_tool_output_findings_always_reach_the_agent(run_hook, tool, policy):
    # e2e E3: for Cursor's own tools updated_mcp_tool_output is ignored, so every output
    # answer with a finding also carries additional_context (codes only, never the text).
    token = secret()
    event = base(
        "cursor/postToolUse.json",
        tool_name=tool,
        tool_output=json.dumps({"stdout": f"TOKEN={token}"}),
    )
    out = clean(run_hook("cursor", event, "--policy", policy), token)
    assert "secret_github_classic" in out["additional_context"]
    # Review N4: Cursor may ignore the replacement, so the note never says the output was
    # redacted or withheld; it is the warning, true whether or not Cursor replaced it.
    context = out["additional_context"]
    assert context.startswith("GuardTrellis warning: this tool output may contain")
    assert "redacted" not in context and "withheld" not in context and "blocked" not in context
    if policy == "agent-default":
        assert out["updated_mcp_tool_output"] == {"stdout": "TOKEN=[SECRET]"}
    else:
        assert "updated_mcp_tool_output" not in out


# --- Patches: added lines are read without their "+" (e2e E5) ---------------------------


def _wrapped_b64(text: str, width: int) -> str:
    import base64

    encoded = base64.b64encode(text.encode()).decode()
    return "\n".join(encoded[i : i + width] for i in range(0, len(encoded), width))


@pytest.mark.parametrize("width", [64, 76])
def test_codex_apply_patch_with_a_wrapped_base64_secret_is_denied(run_hook, width):
    # Each added line starts with "+", a base64 character too, so the encoded pass read
    # every line one character off and the token inside went unseen.
    token = secret()
    body = _wrapped_b64(f"config:\n  github: {token}\n" + "padding line for wrapping\n" * 6, width)
    added = "\n".join("+" + line for line in body.split("\n"))
    patch = f"*** Begin Patch\n*** Add File: notes.txt\n{added}\n*** End Patch\n"
    event = base("codex/PreToolUse.json", tool_name="apply_patch", tool_input={"command": patch})
    out = clean(run_hook("codex", event), token)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert (
        "secret_encoded_github_classic (1)" in out["hookSpecificOutput"]["permissionDecisionReason"]
    )


def test_a_plain_secret_on_an_added_line_is_counted_once(run_hook):
    token = secret()
    patch = f"*** Begin Patch\n*** Add File: a.env\n+TOKEN={token}\n*** End Patch\n"
    event = base("codex/PreToolUse.json", tool_name="apply_patch", tool_input={"command": patch})
    out = clean(run_hook("codex", event), token)
    assert "secret_github_classic (1)" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_a_unified_diff_in_a_prompt_is_read_without_its_markers(run_hook):
    token = secret()
    body = _wrapped_b64(f"github: {token}\n" + "more padding for the wrap\n" * 5, 64)
    diff = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -0,0 +1,9 @@\n" + "\n".join(
        "+" + line for line in body.split("\n")
    )
    event = base("claude-code/UserPromptSubmit.json", prompt=f"apply this:\n{diff}\n")
    out = clean(run_hook("claude-code", event), token)
    assert out["decision"] == "block"


def test_a_tie_between_the_patch_and_its_added_lines_keeps_both_passes_codes():
    """Review N9: check_text returned one pass's decision whole, so on a tie (both log
    under audit) the added-lines pass's codes and wanted action never reached the verdict
    or the audit record. A finding both passes see is still counted once."""
    from guardtrellis.models import Finding

    log = DecisionAction.LOG

    def decide(text: str, **_: Any) -> Decision:
        if text.startswith("*** Begin Patch"):  # the patch as written
            return Decision(log, log, "audit", "tool_args", findings=(Finding("secret_a"),))
        return Decision(  # its added lines
            log,
            DecisionAction.BLOCK,
            "audit",
            "tool_args",
            findings=(Finding("secret_a"), Finding("secret_encoded_b")),
            classes=(("secret", 2),),
        )

    ctx = _base.Context("codex", "PreToolUse", "audit", decide, str)
    patch = "*** Begin Patch\n*** Add File: a.txt\n+anything\n*** End Patch\n"
    verdict = _base.check_text(ctx, patch)
    assert verdict.action == "log" and verdict.wanted == "block"
    assert dict(verdict.codes) == {"secret_a": 1, "secret_encoded_b": 1}
    assert verdict.decision is not None
    assert verdict.decision.counts() == {"secret_a": 1, "secret_encoded_b": 1}
    assert verdict.decision.wanted is DecisionAction.BLOCK
    assert dict(verdict.decision.classes) == {"secret": 2}
