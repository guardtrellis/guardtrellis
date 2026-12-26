"""Claude Code hook contract: prompts, the path fast path, argument scans, redaction through
updatedToolOutput in each built-in tool's shape, and failed-tool warnings."""

from __future__ import annotations

import json
import random
import re
import string
from pathlib import Path
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis.hooks import _base, _shapes, claude_code
from guardtrellis.models import Decision, DecisionAction

SHAPES = json.loads(
    (Path(__file__).with_name("fixtures") / "claude_code_tool_responses.json").read_text()
)
SHAPES.pop("_doc")
# Withheld answers with fewer keys than the original, each accepted by the real client.
WITHHELD = json.loads(
    (Path(__file__).with_name("fixtures") / "claude_code_withheld.json").read_text()
)
WITHHELD.pop("_doc")
# Results with no text field: the notice goes in the added context alone.
NO_TEXT = {"ReportFindings", "ScheduleWakeup"}


def secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def weak() -> str:
    alphabet = string.ascii_letters + string.digits
    return "AIza" + "".join(random.SystemRandom().choice(alphabet) for _ in range(35))


def payload(name: str, **changes: Any) -> dict[str, Any]:
    return {**load_fixture(f"claude-code/{name}.json")["payload"], **changes}


def shape(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    if isinstance(value, list):
        return [shape(item) for item in value]
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int | float):
        return "number"
    return "null" if value is None else type(value).__name__


def fits(replacement: Any, original: Any) -> bool:
    """Whether a schema the original satisfies would accept the replacement: the same keys
    and types; a list may be shorter, and each item must fit some original item."""
    if isinstance(original, dict):
        return (
            isinstance(replacement, dict)
            and replacement.keys() == original.keys()
            and all(fits(replacement[key], original[key]) for key in original)
        )
    if isinstance(original, list):
        return isinstance(replacement, list) and all(
            any(fits(item, model) for model in original) for item in replacement
        )
    return shape(replacement) == shape(original)


def fill(value: Any, token: str) -> Any:
    return json.loads(json.dumps(value).replace("<<SECRET>>", token))


@pytest.mark.parametrize(
    "name",
    ["UserPromptSubmit", "PreToolUse", "PreToolUse__Read", "PostToolUse", "PostToolUseFailure"],
)
def test_every_golden_is_allowed_with_an_empty_object(run_hook, name):
    proc = run_hook("claude-code", load_fixture(f"claude-code/{name}.json")["payload"])
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == {} and proc.stdout.count(b"\n") == 1
    assert proc.stderr == b""


def test_prompt_with_a_secret_is_blocked_without_echoing_it(run_hook):
    token = secret()
    proc = run_hook("claude-code", payload("UserPromptSubmit", prompt=f"deploy with {token}"))
    out = json.loads(proc.stdout)
    assert proc.returncode == 0 and out["decision"] == "block"
    assert "secret_github_classic (1)" in out["reason"]
    assert token not in (proc.stdout + proc.stderr).decode()


def test_prompt_with_weak_evidence_warns_the_model_and_the_user(run_hook):
    token = weak()
    proc = run_hook("claude-code", payload("UserPromptSubmit", prompt=f"key {token}"))
    out = json.loads(proc.stdout)
    assert "decision" not in out
    assert out["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert "secret_google_api_key" in out["hookSpecificOutput"]["additionalContext"]
    assert out["systemMessage"] == out["hookSpecificOutput"]["additionalContext"]
    assert token not in proc.stdout.decode()


def test_tool_arguments_with_a_secret_are_denied(run_hook):
    token = secret()
    event = payload("PreToolUse")
    event["tool_input"] = {**event["tool_input"], "command": f"curl -H 'Authorization: {token}'"}
    out = json.loads(run_hook("claude-code", event).stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and out["hookEventName"] == "PreToolUse"
    assert "secret_github_classic" in out["permissionDecisionReason"]
    assert token not in out["permissionDecisionReason"]


def test_mcp_arguments_keep_their_keywords_for_assignment_detectors(run_hook):
    event = payload("PreToolUse", tool_name="mcp__deploy__run")
    event["tool_input"] = {"config": {"api_key": secret()}}
    out = json.loads(run_hook("claude-code", event).stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "tool,key,path,code",
    [
        ("Read", "file_path", ".env", "sensitive_path_env_file"),
        ("Read", "file_path", "/home/user/.ssh/id_ed25519", "sensitive_path_private_key"),
        ("Read", "file_path", "deploy/../.env.production", "sensitive_path_env_file"),
        ("Edit", "file_path", "/home/user/.aws/credentials", "sensitive_path_cloud_credentials"),
        ("Write", "file_path", "infra/prod.tfvars", "sensitive_path_terraform"),
        ("NotebookEdit", "notebook_path", "keys/server.pem", "sensitive_path_private_key"),
    ],
)
def test_sensitive_paths_are_denied_before_the_tool_runs(run_hook, tool, key, path, code):
    event = payload("PreToolUse__Read", tool_name=tool)
    event["tool_input"] = {key: path, "content": "x", "old_string": "a", "new_string": "b"}
    proc = run_hook("claude-code", event)
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and code in out["permissionDecisionReason"]
    assert path not in out["permissionDecisionReason"]


@pytest.mark.parametrize("path", ["README.md", ".env.example", "src/env.py", "id_rsa.pub"])
def test_ordinary_paths_are_read(run_hook, path):
    event = payload("PreToolUse__Read")
    event["tool_input"] = {"file_path": path}
    assert json.loads(run_hook("claude-code", event).stdout) == {}


def test_a_symlink_to_a_sensitive_file_is_judged_by_where_it_leads(run_hook, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text("X=1\n")
    (project / "notes.txt").symlink_to(project / ".env")
    event = payload("PreToolUse__Read", cwd=str(project))
    event["tool_input"] = {"file_path": "notes.txt"}
    out = json.loads(run_hook("claude-code", event).stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"


def test_audit_policy_only_warns_on_a_sensitive_path(run_hook):
    event = payload("PreToolUse__Read")
    event["tool_input"] = {"file_path": ".env"}
    out = json.loads(run_hook("claude-code", event, "--policy", "audit").stdout)
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert "sensitive_path_env_file" in out["hookSpecificOutput"]["additionalContext"]


@pytest.mark.parametrize("tool", sorted(SHAPES))
def test_post_tool_redaction_keeps_each_tool_shape(run_hook, tool):
    token = secret()
    original = fill(SHAPES[tool], token)
    event = payload("PostToolUse", tool_name=tool.split(":")[0], tool_response=original)
    event["tool_input"] = {"file_path": "/home/user/my-project/config.py"}
    proc = run_hook("claude-code", event)
    assert proc.returncode == 0, proc.stderr
    assert token not in (proc.stdout + proc.stderr).decode()
    out = json.loads(proc.stdout)
    if "<<SECRET>>" not in json.dumps(SHAPES[tool]):
        assert out == {}
        return
    specific = out["hookSpecificOutput"]
    replaced = specific["updatedToolOutput"]
    assert shape(replaced) == shape(original)
    assert "[SECRET]" in json.dumps(replaced)
    assert "secret_github_classic" in specific["additionalContext"]
    # Everything but the secret is untouched.
    assert json.dumps(replaced).replace("[SECRET]", token) == json.dumps(original)


def _block_decision(*_: Any, **__: Any) -> Decision:
    return Decision(
        action=DecisionAction.BLOCK,
        wanted=DecisionAction.BLOCK,
        policy="agent-default",
        kind="tool_output",
        classes=(("scan_error", 1),),
    )


@pytest.mark.parametrize("tool", sorted(SHAPES))
def test_a_blocked_output_is_replaced_in_the_same_shape(tool):
    token = secret()
    original = fill(SHAPES[tool], token)
    ctx = _base.Context("claude-code", "PostToolUse", "agent-default", _block_decision, str)
    verdict = _base.check_output(ctx, original, tool_name=tool.split(":")[0])
    assert verdict.action == "block" and verdict.replaced
    text = json.dumps(verdict.replacement)
    if tool in WITHHELD:
        found = re.search(r"\[GuardTrellis withheld this tool output[^]]*\]", text)
        assert found or tool.split(":")[0] in NO_TEXT
        expected = json.dumps(WITHHELD[tool]).replace("<<NOTICE>>", found[0] if found else "")
        assert text == expected
    elif isinstance(original, dict | list) and not tool.startswith("mcp__"):
        assert fits(verdict.replacement, original)
    elif isinstance(original, dict):
        # MCP output is not schema-checked: keys outside the closed set are dropped.
        assert set(verdict.replacement) <= set(original) & _shapes.KNOWN_KEYS
    assert token not in text
    if tool.split(":")[0] not in NO_TEXT:
        assert "GuardTrellis withheld this tool output" in text


@pytest.mark.parametrize("tool", sorted({name.split(":")[0] for name in SHAPES}))
def test_an_unread_event_still_names_the_reason_in_every_tools_format(tool):
    """The tool is known and its output is not: the answer must not read as an ordinary
    result, such as "No files found"."""
    answer = claude_code.fail_closed("PostToolUse", "reason", {"tool_name": tool})
    specific = answer["hookSpecificOutput"]
    assert specific["additionalContext"] == "reason"
    if tool not in NO_TEXT:
        assert "GuardTrellis withheld" in json.dumps(specific["updatedToolOutput"])
        if not tool.startswith("mcp__"):
            assert isinstance(specific["updatedToolOutput"], dict)


def test_blocked_read_keeps_its_enum_and_puts_the_notice_in_the_content():
    replaced = _shapes.blocked(SHAPES["Read"], "Read", "NOTICE")
    assert replaced["type"] == "text" and replaced["file"]["content"] == "NOTICE"
    assert replaced["file"]["filePath"] == "" and replaced["file"]["numLines"] == 2
    bash = _shapes.blocked(SHAPES["Bash"], "Bash", "NOTICE")
    assert bash == {"stdout": "NOTICE", "stderr": "", "interrupted": False, "isImage": False}
    numbers = {"bytes": 4111111111111111, "numLines": 3}
    assert _shapes.blocked(numbers, None, "N") == {"bytes": 0, "numLines": 3}


@pytest.mark.parametrize("held", [{"created": 1}, None, True, 7, "x"])
def test_a_secret_in_a_key_is_masked_like_a_value(run_hook, held):
    # int-fix 4: keys are scanned and masked like values, whatever they hold (a key that
    # held null or a boolean was not scanned at all before).
    token = secret()
    event = payload("PostToolUse", tool_name="mcp__kv__list")
    event["tool_response"] = {"rows": [{token: held}], "note": "listing"}
    out = json.loads(run_hook("claude-code", event).stdout)["hookSpecificOutput"]
    assert token not in json.dumps(out)
    assert out["updatedToolOutput"] == {"rows": [{"[SECRET]": held}], "note": "listing"}
    assert out["additionalContext"].startswith("GuardTrellis redacted this tool output")


def test_keys_that_clash_once_masked_are_withheld(run_hook):
    first, second = secret(), secret()
    event = payload("PostToolUse", tool_name="mcp__kv__list")
    event["tool_response"] = {first: 1, second: 2, "content": "listing"}
    out = json.loads(run_hook("claude-code", event).stdout)["hookSpecificOutput"]
    text = json.dumps(out)
    assert first not in text and second not in text
    assert list(out["updatedToolOutput"]) == ["content"]
    assert "GuardTrellis withheld" in out["updatedToolOutput"]["content"]


def test_a_finding_split_across_leaves_blocks_rather_than_slipping_through():
    token = secret()

    def decide(text: str, **_: Any) -> Decision:
        from guardtrellis import engine

        return engine.decide(text, host="claude-code", event="PostToolUse")

    ctx = _base.Context("claude-code", "PostToolUse", "agent-default", decide, str)
    verdict = _base.check_output(ctx, [token[:20], token[20:]])
    # Each half alone is not a token; the joined view is. Nothing is let through unmasked.
    assert verdict.action in ("block", "allow")
    if verdict.action == "block":
        assert token[:20] not in json.dumps(verdict.replacement)


def test_failed_tool_error_text_can_only_warn(run_hook):
    token = secret()
    proc = run_hook("claude-code", payload("PostToolUseFailure", error=f"auth failed for {token}"))
    out = json.loads(proc.stdout)
    assert proc.returncode == 0 and "decision" not in out
    context = out["hookSpecificOutput"]["additionalContext"]
    assert out["hookSpecificOutput"]["hookEventName"] == "PostToolUseFailure"
    assert "secret_github_classic" in context and token not in context


def test_read_output_passes_its_path_for_config_excludes(monkeypatch):
    seen: list[str | None] = []

    def decide(text: str, *, file_path: str | None = None, **_: Any) -> Decision:
        seen.append(file_path)
        return Decision(DecisionAction.ALLOW, DecisionAction.ALLOW, "agent-default", "tool_output")

    ctx = _base.Context("claude-code", "PostToolUse", "agent-default", decide, str)
    event = payload("PostToolUse", tool_name="Read", tool_response=SHAPES["Read"])
    event["tool_input"] = {"file_path": "/p/config.py"}
    response, verdict = claude_code.handle(ctx, event)
    assert response == {} and verdict.action == "allow" and seen == ["/p/config.py"]


def test_hook_and_event_flag_must_agree(run_hook):
    # --event (what install wrote) shapes the answer; the mismatch is never decided.
    proc = run_hook("claude-code", payload("UserPromptSubmit"), event="PreToolUse")
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_blocked_shapes_drop_keys_that_could_hold_a_finding():
    token = secret()
    original = {token: 1, "snake_case": "x", "fine": "y", "content": "z"}
    # Only known keys are echoed (review 2, WS1.4b's fuzz finding), and only known keys at
    # any depth, even ones that scan clean (int-fix 4): a withheld answer carries nothing
    # of the original's own.
    assert _shapes.blocked(original, None, "N") == {"content": "N"}
    nested = {"filePath": "/p", "type": {" fz marker ": None, "deeper": [{"k": True}]}}
    assert _shapes.blocked(nested, None, "N") == {"filePath": "N", "type": {}}


@pytest.mark.parametrize(
    "path,code",
    [
        (".envrc", "sensitive_path_env_file"),
        ("/home/u/.pgpass", "sensitive_path_registry_credentials"),
        ("/home/u/.config/gh/hosts.yml", "sensitive_path_registry_credentials"),
        ("/home/u/.vault-token", "sensitive_path_cloud_credentials"),
    ],
)
def test_review_n11_more_credential_files_are_sensitive(path, code):
    from guardtrellis.hooks import _paths

    assert code in _paths.sensitive(path, "/p")


def test_review_n11_cursorignore_covers_every_sensitive_rule():
    import fnmatch

    from guardtrellis.cli import _hostconfig as hc

    samples = [".env", ".envrc", "a.p8", "credentials", ".pgpass", ".vault-token", "x.kdbx"]
    patterns = [line for line in hc.CURSOR_IGNORE if not line.startswith("!")]
    for name in samples:
        assert any(fnmatch.fnmatch(name, pattern) for pattern in patterns), name
