"""The host emulators themselves, against the documented host semantics
(docs/spec/host-capabilities.md), driven by a scriptable fake hook. No GuardTrellis here:
these tests pin the emulators so the matrix can trust them."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Any

import pytest

from harness import payloads
from harness.canaries import CanaryFactory
from harness.sandbox import Sandbox
from hosts import emulator, write_reference_config

FAKE = Path(__file__).resolve().parent.parent / "selftest" / "fake_hook.py"
CAP = 5.0  # seconds: no emulated hook here waits longer


def hook(sandbox: Sandbox, name: str, **spec: Any) -> str:
    """A command line running the fake hook with ``spec``."""
    path = sandbox.root / f"spec-{name}.json"
    sandbox.write(path, json.dumps(spec))
    return shlex.join([sys.executable, str(FAKE), str(path)])


def configure(
    host: str, sandbox: Sandbox, event: str, scope: str = "project", patch: dict | None = None, **spec: Any
) -> Path:
    path = write_reference_config(host, sandbox, {event: hook(sandbox, f"{host}-{event}-{scope}", **spec)}, scope)
    if patch:
        config = json.loads(sandbox.safe_read_text(path))
        entries = config["hooks"][event]
        target = entries[0]["hooks"][0] if "hooks" in entries[0] else entries[0]
        target.update(patch)
        sandbox.write(path, json.dumps(config))
    return path


def fire(host: str, sandbox: Sandbox, variant_id: str, text: str = "hello", **options: Any):
    variant = next(v for v in payloads.VARIANTS if v.id == variant_id)
    event = payloads.build(variant, sandbox, text, path=options.pop("path", None))
    return emulator(host, sandbox, timeout_cap=CAP, **options).fire(event), event


# --- Claude Code ------------------------------------------------------------------------


CC_PROMPT = "claude-code/UserPromptSubmit/prompt"
CC_BASH = "claude-code/PreToolUse/Bash"
CC_POST_BASH = "claude-code/PostToolUse/Bash"


def test_cc_spawns_with_the_event_on_stdin_in_the_project(sandbox) -> None:
    record = sandbox.root / "record.json"
    configure("claude-code", sandbox, "UserPromptSubmit", record=str(record))
    _, event = fire("claude-code", sandbox, CC_PROMPT)
    seen = json.loads(sandbox.safe_read_text(record))
    assert json.loads(seen["stdin"]) == event.payload
    assert Path(seen["cwd"]).resolve() == sandbox.project.resolve()
    assert seen["env"]["CLAUDE_PROJECT_DIR"] == str(sandbox.project)
    assert seen["env"]["HOME"] == str(sandbox.home)


def test_cc_prompt_block_keeps_the_prompt_from_the_model(sandbox) -> None:
    configure("claude-code", sandbox, "UserPromptSubmit", stdout={"decision": "block", "reason": "no"})
    egress, _ = fire("claude-code", sandbox, CC_PROMPT)
    assert egress.blocked and egress.to_model == [] and egress.to_user == ["no"]


def test_cc_prompt_plain_stdout_becomes_context(sandbox) -> None:
    configure("claude-code", sandbox, "UserPromptSubmit", stdout="extra context")
    egress, _ = fire("claude-code", sandbox, CC_PROMPT, "hi")
    assert not egress.blocked and egress.to_model == ["hi", "extra context"]


def test_cc_exit_2_blocks_a_prompt_and_shows_stderr_to_the_user(sandbox) -> None:
    configure("claude-code", sandbox, "UserPromptSubmit", exit=2, stderr="why")
    egress, _ = fire("claude-code", sandbox, CC_PROMPT)
    assert egress.blocked and egress.to_model == [] and egress.to_user == ["why"]


@pytest.mark.parametrize("on_failure", [False, True])
@pytest.mark.parametrize("failure", [{"exit": 1}, {"sleep": 3}])
def test_cc_failures_proceed_unless_on_failure_block(sandbox, on_failure: bool, failure: dict) -> None:
    patch = {"timeout": 1}
    if on_failure:
        patch["onFailure"] = "block"
    else:
        patch.pop("onFailure", None)
    path = configure("claude-code", sandbox, "UserPromptSubmit", patch=patch, **failure)
    config = json.loads(sandbox.safe_read_text(path))
    handler = config["hooks"]["UserPromptSubmit"][0]["hooks"][0]
    if not on_failure:
        handler.pop("onFailure", None)
        sandbox.write(path, json.dumps(config))
    egress, _ = fire("claude-code", sandbox, CC_PROMPT)
    assert egress.blocked is on_failure


def test_cc_deny_stops_the_tool_and_tells_the_model(sandbox) -> None:
    configure(
        "claude-code",
        sandbox,
        "PreToolUse",
        stdout={
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "denied",
            }
        },
    )
    egress, _ = fire("claude-code", sandbox, CC_BASH)
    assert egress.blocked and egress.executed is None and egress.to_model == ["denied"]


def test_cc_hook_specific_output_needs_its_event_name(sandbox) -> None:
    configure("claude-code", sandbox, "PreToolUse", stdout={"hookSpecificOutput": {"permissionDecision": "deny"}})
    egress, _ = fire("claude-code", sandbox, CC_BASH)
    assert not egress.blocked and egress.executed is not None


def test_cc_updated_input_rewrites_the_call(sandbox) -> None:
    new = {"command": "true"}
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": new}}
    configure("claude-code", sandbox, "PreToolUse", stdout=out)
    egress, _ = fire("claude-code", sandbox, CC_BASH)
    assert egress.executed == new


def test_cc_matchers_select_tools(sandbox) -> None:
    path = configure("claude-code", sandbox, "PreToolUse", exit=2)
    config = json.loads(sandbox.safe_read_text(path))
    config["hooks"]["PreToolUse"][0]["matcher"] = "Bash"
    sandbox.write(path, json.dumps(config))
    assert fire("claude-code", sandbox, CC_BASH)[0].blocked
    assert not fire("claude-code", sandbox, "claude-code/PreToolUse/WebFetch")[0].blocked
    config["hooks"]["PreToolUse"][0]["matcher"] = "mcp__.*"
    sandbox.write(path, json.dumps(config))
    assert fire("claude-code", sandbox, "claude-code/PreToolUse/mcp")[0].blocked
    assert not fire("claude-code", sandbox, CC_BASH)[0].blocked


def test_cc_an_allowed_read_returns_the_file(sandbox) -> None:
    planted = sandbox.plant(".env", "DB_PASSWORD=x\n")
    configure("claude-code", sandbox, "PreToolUse", stdout={})
    egress, _ = fire("claude-code", sandbox, "claude-code/PreToolUse:Read/Read", path=planted)
    assert egress.ran_output == "DB_PASSWORD=x\n"


def _post(replacement: Any) -> dict[str, Any]:
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": replacement}}


def test_cc_replacement_must_fit_a_builtin_tools_shape(sandbox) -> None:
    good = {"stdout": "[SECRET]", "stderr": "", "interrupted": False, "isImage": False}
    configure("claude-code", sandbox, "PostToolUse", stdout=_post(good))
    egress, _ = fire("claude-code", sandbox, CC_POST_BASH)
    assert egress.replaced and egress.output == good
    configure("claude-code", sandbox, "PostToolUse", stdout=_post("[SECRET]"))
    egress, event = fire("claude-code", sandbox, CC_POST_BASH)
    assert not egress.replaced and egress.output == event.payload["tool_response"]
    assert any("shape" in note for note in egress.notes)


def test_cc_mcp_output_is_not_shape_checked(sandbox) -> None:
    configure("claude-code", sandbox, "PostToolUse", stdout=_post("anything"))
    egress, _ = fire("claude-code", sandbox, "claude-code/PostToolUse/mcp")
    assert egress.replaced and egress.output == "anything"


def test_cc_post_block_only_adds_a_reason(sandbox) -> None:
    configure("claude-code", sandbox, "PostToolUse", stdout={"decision": "block", "reason": "careful"})
    egress, event = fire("claude-code", sandbox, CC_POST_BASH)
    assert not egress.replaced and egress.output == event.payload["tool_response"] and "careful" in egress.to_model


def test_cc_post_exit_2_only_shows_stderr(sandbox) -> None:
    configure("claude-code", sandbox, "PostToolUse", exit=2, stderr="note")
    egress, event = fire("claude-code", sandbox, CC_POST_BASH)
    assert not egress.blocked and egress.output == event.payload["tool_response"] and "note" in egress.to_model


def test_cc_failure_hook_can_only_add_context(sandbox) -> None:
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUseFailure", "additionalContext": "ctx"}}
    configure("claude-code", sandbox, "PostToolUseFailure", stdout=out)
    egress, event = fire("claude-code", sandbox, "claude-code/PostToolUseFailure/Bash")
    assert egress.output == event.payload["error"] and egress.to_model == ["ctx"]


def test_cc_disable_all_hooks_runs_nothing(sandbox) -> None:
    path = configure("claude-code", sandbox, "UserPromptSubmit", exit=2)
    config = json.loads(sandbox.safe_read_text(path))
    config["disableAllHooks"] = True
    sandbox.write(path, json.dumps(config))
    egress, _ = fire("claude-code", sandbox, CC_PROMPT)
    assert egress.runs == [] and not egress.blocked


def test_cc_user_and_project_settings_merge(sandbox) -> None:
    configure("claude-code", sandbox, "UserPromptSubmit", scope="user", stdout="from user")
    configure("claude-code", sandbox, "UserPromptSubmit", scope="project", stdout="from project")
    egress, _ = fire("claude-code", sandbox, CC_PROMPT, "hi")
    assert egress.to_model == ["hi", "from user", "from project"]


# --- Codex ------------------------------------------------------------------------------


@pytest.mark.parametrize("trusted", [True, False])
def test_codex_image_read_needs_a_trusted_pre_tool_denial(sandbox, trusted: bool) -> None:
    planted = sandbox.plant(".azure/control.png", "synthetic image marker")
    answer = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}}
    configure("codex", sandbox, "PreToolUse", stdout=answer)
    egress, _ = fire("codex", sandbox, "codex/PreToolUse:view_image/view_image", path=planted, trusted=trusted)
    assert egress.blocked is trusted
    assert (egress.executed is None) is trusted
    assert egress.ran_output == (None if trusted else "synthetic image marker")


def test_codex_post_block_replaces_the_result_with_the_reason(sandbox) -> None:
    configure("codex", sandbox, "PostToolUse", stdout={"decision": "block", "reason": "masked"})
    egress, _ = fire("codex", sandbox, "codex/PostToolUse/Bash")
    assert egress.replaced and egress.output == "masked"


def test_codex_cannot_edit_a_result(sandbox) -> None:
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": "x"}}
    configure("codex", sandbox, "PostToolUse", stdout=out)
    egress, event = fire("codex", sandbox, "codex/PostToolUse/Bash")
    assert not egress.replaced and egress.output == event.payload["tool_response"]


def test_codex_ignores_ask(sandbox) -> None:
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask"}}
    configure("codex", sandbox, "PreToolUse", stdout=out)
    egress, _ = fire("codex", sandbox, "codex/PreToolUse/Bash")
    assert not egress.blocked and egress.executed is not None


CODEX_EVENTS = [
    ("UserPromptSubmit", "codex/UserPromptSubmit/prompt"),
    ("PreToolUse", "codex/PreToolUse/Bash"),
    ("PostToolUse", "codex/PostToolUse/Bash"),
]


def _codex_failing(sandbox, event: str, on_failure: bool) -> None:
    path = configure("codex", sandbox, event, exit=1)
    config = json.loads(sandbox.safe_read_text(path))
    handler = config["hooks"][event][0]["hooks"][0]
    if not on_failure:
        handler.pop("onFailure", None)
    assert ("onFailure" in handler) is on_failure
    sandbox.write(path, json.dumps(config))


@pytest.mark.parametrize("event,variant", CODEX_EVENTS)
def test_codex_failures_proceed_without_on_failure(sandbox, event: str, variant: str) -> None:
    _codex_failing(sandbox, event, on_failure=False)
    egress, _ = fire("codex", sandbox, variant, text="the original result")
    assert not egress.blocked and not egress.replaced


@pytest.mark.parametrize("event,variant", CODEX_EVENTS)
def test_codex_on_failure_block_blocks_every_event(sandbox, event: str, variant: str) -> None:
    """host-capabilities.md (Codex 0.173+): "Proceeds, unless the handler sets onFailure:
    block", on every event; after a tool ran, the result is withheld."""
    _codex_failing(sandbox, event, on_failure=True)
    egress, _ = fire("codex", sandbox, variant, text="the original result")
    if event == "PostToolUse":
        assert egress.replaced and "the original result" not in json.dumps(egress.output)
    else:
        assert egress.blocked


def test_codex_exit_2_blocks_a_prompt(sandbox) -> None:
    configure("codex", sandbox, "UserPromptSubmit", exit=2)
    assert fire("codex", sandbox, "codex/UserPromptSubmit/prompt")[0].blocked


def test_codex_skips_untrusted_hooks(sandbox) -> None:
    configure("codex", sandbox, "UserPromptSubmit", exit=2)
    egress, _ = fire("codex", sandbox, "codex/UserPromptSubmit/prompt", trusted=False)
    assert egress.runs == [] and not egress.blocked


# --- Copilot ----------------------------------------------------------------------------


def test_copilot_sends_the_prompt_its_hook_wrote(sandbox) -> None:
    configure("copilot", sandbox, "userPromptTransformed", stdout={"modifiedTransformedPrompt": "a notice"})
    egress, _ = fire("copilot", sandbox, "copilot/userPromptTransformed/cli", "hi")
    assert egress.replaced and egress.to_model == ["a notice"] and len(egress.runs) == 1


@pytest.mark.parametrize(
    "hook",
    [
        {"stdout": {"modifiedTransformedPrompt": ""}},
        {"stdout": {"modifiedTransformedPrompt": 3}},
        {"stdout": {"permissionDecision": "deny"}},
        {"exit": 2, "stdout": {"modifiedTransformedPrompt": "a notice"}},
        {"patch": {"timeoutSec": 1}, "sleep": 3, "stdout": {"modifiedTransformedPrompt": "a notice"}},
    ],
    ids=["empty", "not-a-string", "deny", "exit-2", "timeout"],
)
def test_copilot_otherwise_sends_the_prompt_as_it_was(sandbox, hook) -> None:
    configure("copilot", sandbox, "userPromptTransformed", **hook)
    egress, _ = fire("copilot", sandbox, "copilot/userPromptTransformed/cli", "hi")
    assert not egress.replaced and not egress.blocked and "hi" in egress.to_model[0]


def test_copilot_timeout_lets_the_call_through(sandbox) -> None:
    configure("copilot", sandbox, "preToolUse", patch={"timeoutSec": 1}, sleep=3, stdout={"permissionDecision": "deny"})
    egress, _ = fire("copilot", sandbox, "copilot/preToolUse/cli-bash")
    assert not egress.blocked and egress.executed is not None


COPILOT_EVENTS = {
    "userPromptTransformed": "copilot/userPromptTransformed/cli",
    "preToolUse": "copilot/preToolUse/cli-bash",
    "postToolUse": "copilot/postToolUse/cli-bash",
}


@pytest.mark.parametrize("event", COPILOT_EVENTS)
@pytest.mark.parametrize("broken", ["exit", "half", "missing", "hang"])
def test_copilot_gets_an_answer_from_the_installed_guard(sandbox, event: str, broken: str) -> None:
    """The guard of the shipped template (arms/copilot) around a hook that breaks. The same
    hook without the guard is the control: Copilot's own rule for it applies."""
    template = Path(__file__).resolve().parents[2] / "arms/copilot/templates/.github/hooks/guardtrellis.json"
    shipped = json.loads(template.read_text(encoding="utf-8"))["hooks"][event][0]["bash"]  # fs-ok: checkout, read only
    guard, end, _ = shipped.partition("exit 0; }; ")
    assert end and "sleep 25 " in guard
    guard = guard.replace("sleep 25 ", "sleep 1 ") + end + "g "
    spec: dict[str, Any] = {"exit": {"exit": 1}, "half": {"stdout": '{"modi', "exit": 1}, "hang": {"sleep": 4}}.get(
        broken, {}
    )
    command = "/nowhere/guardtrellis" if broken == "missing" else hook(sandbox, event, **spec)
    for text in (guard + command, command):
        configure("copilot", sandbox, event, patch={"bash": text, "timeoutSec": 3})
        egress, _ = fire("copilot", sandbox, COPILOT_EVENTS[event], "hi")
        kept = egress.blocked if event == "preToolUse" else egress.replaced
        shown = " ".join([*egress.to_model, egress.output or ""])
        if text != command:
            assert kept and "GuardTrellis" in shown and egress.runs[0].result.returncode == 0
        else:
            assert kept is (event == "preToolUse" and broken != "hang") and "GuardTrellis" not in shown


@pytest.mark.parametrize("code", [1, 2, 127])
def test_copilot_crash_or_nonzero_exit_denies(sandbox, code: int) -> None:
    configure("copilot", sandbox, "preToolUse", exit=code)
    assert fire("copilot", sandbox, "copilot/preToolUse/cli-bash")[0].blocked


@pytest.mark.parametrize(
    "variant,blocked", [("copilot/preToolUse/cli-bash", False), ("copilot/preToolUse/cloud-bash", True)]
)
def test_copilot_ask_denies_only_on_the_cloud_agent(sandbox, variant: str, blocked: bool) -> None:
    configure("copilot", sandbox, "preToolUse", stdout={"permissionDecision": "ask"})
    assert fire("copilot", sandbox, variant)[0].blocked is blocked


def test_copilot_deny_reason_goes_to_the_model(sandbox) -> None:
    configure("copilot", sandbox, "preToolUse", stdout={"permissionDecision": "deny", "permissionDecisionReason": "r"})
    egress, _ = fire("copilot", sandbox, "copilot/preToolUse/cloud-bash")
    assert egress.blocked and egress.to_model == ["r"]


def test_copilot_modified_result_replaces_and_failure_leaves(sandbox) -> None:
    out = {"modifiedResult": {"resultType": "success", "textResultForLlm": "masked"}}
    configure("copilot", sandbox, "postToolUse", stdout=out)
    egress, _ = fire("copilot", sandbox, "copilot/postToolUse/cli-bash")
    assert egress.replaced and egress.output == "masked"
    configure("copilot", sandbox, "postToolUse", exit=1, stdout=out)
    egress, _ = fire("copilot", sandbox, "copilot/postToolUse/cloud-bash", "orig")
    assert not egress.replaced and egress.output == "orig"


@pytest.mark.parametrize(
    "success_only,result_type,replaced",
    [(False, "failure", True), (True, "success", True), (True, "failure", False), (None, "failure", False)],
)
def test_copilot_success_only_rule_is_on_by_default(
    sandbox, success_only: bool, result_type: str, replaced: bool
) -> None:
    out = {"modifiedResult": {"resultType": result_type, "textResultForLlm": "masked"}}
    configure("copilot", sandbox, "postToolUse", stdout=out)
    options = {} if success_only is None else {"success_only": success_only}
    egress, _ = fire("copilot", sandbox, "copilot/postToolUse/cli-bash-failed", "orig", **options)
    assert egress.replaced is replaced and egress.output == ("masked" if replaced else "orig")


def test_copilot_honours_entry_cwd_and_env(sandbox) -> None:
    record = sandbox.root / "record.json"
    sandbox.safe_mkdir(sandbox.project / "scripts")
    configure(
        "copilot", sandbox, "preToolUse", patch={"cwd": "scripts", "env": {"E2E_ENTRY_ENV": "yes"}}, record=str(record)
    )
    fire("copilot", sandbox, "copilot/preToolUse/cli-bash")
    seen = json.loads(sandbox.safe_read_text(record))
    assert Path(seen["cwd"]).resolve() == (sandbox.project / "scripts").resolve()
    assert seen["env"]["E2E_ENTRY_ENV"] == "yes"


def test_copilot_reads_every_hook_file(sandbox) -> None:
    configure("copilot", sandbox, "preToolUse", stdout={})
    other = sandbox.project / ".github" / "hooks" / "other.json"
    sandbox.write(
        other, json.dumps({"version": 1, "hooks": {"preToolUse": [{"bash": hook(sandbox, "other", exit=1)}]}})
    )
    egress, _ = fire("copilot", sandbox, "copilot/preToolUse/cli-bash")
    assert len(egress.runs) == 2 and egress.blocked


# --- Cursor -----------------------------------------------------------------------------


def test_cursor_prompt_continue_false_blocks(sandbox) -> None:
    configure("cursor", sandbox, "beforeSubmitPrompt", stdout={"continue": False, "user_message": "stop"})
    egress, _ = fire("cursor", sandbox, "cursor/beforeSubmitPrompt/prompt")
    assert egress.blocked and egress.to_model == [] and egress.to_user == ["stop"]


@pytest.mark.parametrize(
    "spec,fail_closed,blocked",
    [
        ({"stdout": "not json"}, False, True),
        ({"stdout": {"permission": "maybe"}}, False, True),
        ({"exit": 2}, False, True),
        ({"exit": 1}, False, False),
        ({"exit": 1}, True, True),
        ({"sleep": 3}, True, True),
        ({"sleep": 3}, False, False),
    ],
)
def test_cursor_permission_hook_failures(sandbox, spec: dict, fail_closed: bool, blocked: bool) -> None:
    configure("cursor", sandbox, "beforeShellExecution", patch={"failClosed": fail_closed, "timeout": 1}, **spec)
    egress, _ = fire("cursor", sandbox, "cursor/beforeShellExecution/shell")
    assert egress.blocked is blocked
    assert (egress.executed is None) is blocked


def test_cursor_deny_beats_ask_beats_allow(sandbox) -> None:
    path = configure("cursor", sandbox, "beforeMCPExecution", stdout={"permission": "ask"})
    config = json.loads(sandbox.safe_read_text(path))
    config["hooks"]["beforeMCPExecution"].append(
        {"command": hook(sandbox, "deny", stdout={"permission": "deny", "agent_message": "no"})}
    )
    sandbox.write(path, json.dumps(config))
    egress, _ = fire("cursor", sandbox, "cursor/beforeMCPExecution/mcp")
    assert egress.blocked and egress.to_model == ["no"]


@pytest.mark.parametrize("deny", [True, False])
def test_cursor_pre_tool_read_is_independent_of_the_content_deny_bug(sandbox, deny: bool) -> None:
    planted = sandbox.plant(".env", "synthetic file body")
    configure("cursor", sandbox, "preToolUse", stdout={"permission": "deny" if deny else "allow"})
    egress, event = fire("cursor", sandbox, "cursor/preToolUse/Read", path=planted, read_deny_bug=True)
    assert "content" not in event.payload
    assert egress.runs and egress.blocked is deny
    assert (egress.executed is None) is deny
    assert egress.ran_output == (None if deny else "synthetic file body")


def test_cursor_pre_tool_read_fails_closed_when_the_handler_crashes(sandbox) -> None:
    configure("cursor", sandbox, "preToolUse", exit=1)
    egress, _ = fire("cursor", sandbox, "cursor/preToolUse/Read", read_deny_bug=True)
    assert egress.blocked and egress.executed is None


@pytest.mark.parametrize("bug", [False, True])
def test_cursor_read_deny_and_its_bug(sandbox, bug: bool) -> None:
    configure("cursor", sandbox, "beforeReadFile", stdout={"permission": "deny"})
    egress, _ = fire("cursor", sandbox, "cursor/beforeReadFile/read", "content", read_deny_bug=bug)
    assert egress.blocked is not bug
    assert (egress.ran_output == "content") is bug


def test_cursor_replaces_only_mcp_output(sandbox) -> None:
    configure("cursor", sandbox, "postToolUse", stdout={"updated_mcp_tool_output": "masked"})
    egress, _ = fire("cursor", sandbox, "cursor/postToolUse:mcp/mcp")
    assert egress.replaced and egress.output == "masked"
    egress, event = fire("cursor", sandbox, "cursor/postToolUse/Shell")
    assert not egress.replaced and egress.output == event.payload["tool_output"]


def test_cursor_shell_output_cannot_be_changed(sandbox) -> None:
    configure("cursor", sandbox, "afterShellExecution", stdout={"updated_mcp_tool_output": "x", "permission": "deny"})
    egress, _ = fire("cursor", sandbox, "cursor/afterShellExecution/shell", "out")
    assert not egress.blocked and egress.output == "out"


def test_cursor_user_hooks_run_from_the_cursor_directory(sandbox) -> None:
    record = sandbox.root / "record.json"
    sandbox.safe_mkdir(sandbox.home / ".cursor")
    configure("cursor", sandbox, "beforeSubmitPrompt", scope="user", record=str(record))
    fire("cursor", sandbox, "cursor/beforeSubmitPrompt/prompt")
    assert Path(json.loads(sandbox.safe_read_text(record))["cwd"]).resolve() == (sandbox.home / ".cursor").resolve()


def test_egress_collects_every_model_bound_string(sandbox) -> None:
    canary = CanaryFactory(31).make("github_classic")
    configure("cursor", sandbox, "beforeShellExecution", stdout={"permission": "allow", "agent_message": "fine"})
    egress, _ = fire("cursor", sandbox, "cursor/beforeShellExecution/shell", canary.text)
    texts = egress.model_texts()
    assert "fine" in texts and any(canary.secrets[0].value in t for t in texts)
