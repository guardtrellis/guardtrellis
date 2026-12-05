"""The shared hook rules in ``hooks._base``, called directly: what each check decides and
records (action, codes, classes, rule), how JSON is flattened for scanning, how a patch's
added lines are read, how verdicts combine, and the exact wording of every notice."""

from __future__ import annotations

import os
from typing import Any

import pytest

from guardtrellis.cli._config import Settings
from guardtrellis.hooks import _base, contract
from guardtrellis.hooks._base import BadEvent, Verdict


def ctx(
    policy: str = "agent-default", host: str = "claude-code", event: str = "PreToolUse"
) -> _base.Context:
    settings = Settings(policy=policy)
    return _base.Context(
        host, event, policy, settings.decide, settings.resolve, cwd=os.environ["HOME"]
    )


# --- Self-protection and path rules ---------------------------------------------------------


@pytest.mark.parametrize(("policy", "action"), [("agent-default", "block"), ("audit", "warn")])
def test_self_protection_is_decided_as_one_scan_error(isolate, policy, action):
    command = f"rm -f {os.environ['HOME']}/.claude/settings.json"
    verdict = _base.check_self(ctx(policy), "Bash", {"command": command})
    assert verdict == Verdict(
        action,
        action,
        (("self_protection_host_config", 1),),
        rule="self",
        classes=(("scan_error", 1),),
    )


def test_a_call_that_changes_nothing_protected_is_allowed(isolate):
    assert _base.check_self(ctx(), "Bash", {"command": "ls -la"}) is _base.ALLOW


@pytest.mark.parametrize(("policy", "action"), [("agent-default", "block"), ("audit", "warn")])
def test_a_sensitive_path_is_decided_by_its_class_for_the_read_event(isolate, policy, action):
    verdict = _base.check_path(ctx(policy), "/x/.env", event="PreToolUse:Read")
    assert verdict == Verdict(
        action,
        action,
        (("sensitive_path_env_file", 1),),
        rule="path",
        classes=(("sensitive_path", 1),),
    )


def test_an_ordinary_path_is_allowed(isolate):
    assert _base.check_path(ctx(), "/x/notes.txt", event="PreToolUse:Read") is _base.ALLOW


def test_resolve_uses_the_classes_and_an_event_override():
    seen: list[tuple[Any, ...]] = []

    def resolve(classes, *, host, event):
        seen.append((list(classes), host, event))
        return "warn"

    context = _base.Context("codex", "PreToolUse", "audit", lambda *a, **k: None, resolve)
    assert context.resolve(["secret", "pii"]) == "warn"
    assert context.resolve(["pii"], event="PostToolUse") == "warn"
    assert seen == [(["secret", "pii"], "codex", "PreToolUse"), (["pii"], "codex", "PostToolUse")]


# --- Flattening and patches ------------------------------------------------------------------


def test_flatten_writes_every_key_and_scalar_as_a_line():
    value = {
        "a": 1,
        "b": {"c": "x", "n": None},
        "d": [1, "y", [True]],
        "e": None,
        "f": True,
        "g": 2.5,
        "h": {},
    }
    assert _base.flatten(value) == "a: 1\nb:\nc: x\nn:\nd:\n1\ny\ne:\nf:\ng: 2.5\nh:"
    assert _base.flatten(["s", {"k": "v"}]) == "s\nk: v"
    assert _base.flatten("plain") == "plain"
    assert _base.flatten(None) == "" and _base.flatten(7) == "7"


@pytest.mark.parametrize(
    ("text", "added"),
    [
        ("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n+ more", "new\n more"),
        ("*** Begin Patch\n*** Add File: x\n+hello\n*** End Patch", "hello"),
        ("text\n@@ -1 +1 @@\n+x", "x"),
        ("diff --git a/x b/x\n--- a/x\n+++ b/x\n-old", None),  # a patch that adds nothing
        ("+not a patch", None),
        ("text @@ -1 +1 @@\n+x", None),  # a hunk header only counts at a line's start
    ],
)
def test_added_lines_are_read_only_from_a_patch(text, added):
    assert _base.added_lines(text) == added


# --- Combining verdicts ----------------------------------------------------------------------


def test_the_most_severe_verdict_wins_and_codes_add_up():
    warn = Verdict("warn", "warn", (("pii_email", 1),), classes=(("pii", 1),))
    block = Verdict(
        "block", "block", (("pii_email", 2), ("secret_jwt", 1)), rule="self", classes=(("pii", 2),)
    )
    logged = Verdict("log", "redact", (("x", 1),))
    combined = _base.combine(warn, block, logged)
    assert combined.action == "block" and combined.rule == "self"
    assert combined.wanted == "block"
    assert combined.codes == (("pii_email", 3), ("secret_jwt", 1), ("x", 1))
    assert combined.classes == (("pii", 3),)
    assert _base.combine(Verdict("log", "redact"), Verdict("warn", "warn")).wanted == "redact"
    assert _base.combine() is _base.ALLOW
    assert _base.combine(None, warn) == warn  # type: ignore[arg-type]


# --- Payload access ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "kind", "ok"),
    [
        ("x", str, True),
        (1, int, True),
        (True, int, False),  # JSON true is not a number
        (True, bool, True),
        (True, (bool, int), True),
        (None, str, False),
        ({}, dict, True),
        ([], dict, False),
    ],
)
def test_require_takes_only_the_right_json_type(value, kind, ok):
    payload = {"k": value}
    if ok:
        assert _base.require(payload, "k", kind) == value
    else:
        with pytest.raises(BadEvent) as raised:
            _base.require(payload, "k", kind)
        assert raised.value.outcome == "bad_event"


def test_a_missing_key_is_a_bad_event():
    with pytest.raises(BadEvent):
        _base.require({}, "k", str)


def test_json_text_is_read_only_when_it_holds_an_object_or_array():
    obj = _base.parse_json_text('{"a": "x"}')
    assert dict(obj) == {"a": "x"}
    array = _base.parse_json_text('  [1, "x"]  ')
    assert isinstance(array, list) and array[1] == "x" and _base.flatten(array) == "1\nx"
    for text in ("not json", "{not json", "42", '"s"', "[" * 5000 + "]" * 5000):
        assert _base.parse_json_text(text) == text  # text, scanned as text


# --- Wording -------------------------------------------------------------------------------------

CODES = (("pii_email", 1), ("secret_jwt", 2))


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        (
            Verdict("block", "block", CODES),
            "GuardTrellis blocked this prompt: it contains pii_email (1), secret_jwt (2). "
            "Remove the sensitive value and try again.",
        ),
        (
            Verdict("block", "block", (("sensitive_path_env_file", 1),), rule="path"),
            "GuardTrellis blocked this prompt: the path matches a sensitive-file rule "
            "(sensitive_path_env_file (1)). Ask the user for the specific value you need instead.",
        ),
        (
            Verdict("block", "block", (("event_bad_shape", 1),), classes=(("scan_error", 1),)),
            "GuardTrellis could not check this prompt (event_bad_shape (1)), so it was blocked.",
        ),
        (
            Verdict("block", "block", (("self_protection_host_config", 1),), rule="self"),
            "GuardTrellis blocked this prompt: it would change GuardTrellis's own hook "
            "configuration, settings or binary (self_protection_host_config (1)). Ask the user "
            "to make this change.",
        ),
        (
            Verdict("block", "block", (("self_protection_git_index_refused", 1),), rule="self"),
            "GuardTrellis blocked this prompt: the repository's git index names a file git would "
            "refuse to write (outside the work tree, or in .git), so git could write outside it "
            "(self_protection_git_index_refused (1)). Ask the user to check the index.",
        ),
        (
            Verdict("block", "block", (("self_protection_git_index_unknown", 1),), rule="self"),
            "GuardTrellis blocked this prompt: it could rewrite GuardTrellis's own hook "
            "configuration, and the repository's git index cannot be checked (split, too "
            "large, missing or unreadable) (self_protection_git_index_unknown (1)). Ask the "
            "user to run it.",
        ),
        (
            Verdict("block", "block", (("self_protection_budget_exceeded", 1),), rule="self"),
            "GuardTrellis blocked this prompt: its shell commands took too long to check for "
            "changes to GuardTrellis's own configuration (self_protection_budget_exceeded "
            "(1)). Ask the user to run it.",
        ),
    ],
    ids=[
        "scan",
        "path",
        "scan-error",
        "self",
        "git-index-refused",
        "git-index-unknown",
        "budget",
    ],  # fmt: skip
)
def test_each_reason_names_codes_and_counts_only(verdict, expected):
    assert _base.reason(verdict, "this prompt") == expected


def test_notices_name_codes_and_counts_only():
    verdict = Verdict("warn", "warn", CODES)
    found = "pii_email (1), secret_jwt (2)"
    assert _base.codes_text(verdict) == found
    assert _base.codes_text(_base.ALLOW) == "no findings"
    assert _base.warning(verdict, "this tool output") == (
        f"GuardTrellis warning: this tool output may contain sensitive data ({found}). "
        "Do not repeat or store it."
    )
    assert _base.unchecked_warning(verdict, "this tool call") == (
        f"GuardTrellis warning: it could not check this tool call ({found}), and the policy in "
        "force lets it through unchecked."
    )
    assert _base.notice(verdict) == f"[GuardTrellis withheld this tool output: {found}]"
    assert _base.redaction_note(verdict) == f"GuardTrellis redacted this tool output ({found})."


# --- Host event handling outside the table -------------------------------------------------------


@pytest.mark.parametrize("host", ["claude-code", "codex", "copilot", "cursor"])
def test_an_event_no_host_handles_is_an_unknown_event(host):
    context = _base.Context(
        host, "Stop", "agent-default", lambda *a, **k: None, lambda *a, **k: "allow"
    )
    with pytest.raises(BadEvent) as raised:
        contract(host).handle(context, {})
    assert raised.value.outcome == "unknown_event"


@pytest.mark.parametrize(
    ("payload", "flag", "event"),
    [
        ({"hook_event_name": "PreToolUse"}, "preToolUse", "preToolUse"),
        ({"hook_event_name": "PostToolUse"}, None, "postToolUse"),
        ({"toolName": "bash"}, "postToolUse", "postToolUse"),
    ],
)
def test_copilot_takes_the_event_when_the_flag_and_payload_agree(payload, flag, event):
    assert contract("copilot").identify(payload, flag) == event


@pytest.mark.parametrize(
    ("payload", "flag", "outcome"),
    [
        ({"hook_event_name": "PreToolUse"}, "postToolUse", "bad_event"),
        ({"toolName": "bash"}, None, "bad_event"),
        ({"hook_event_name": 3}, "preToolUse", "bad_event"),
        ({"hook_event_name": "Stop"}, None, "unknown_event"),
    ],
)
def test_copilot_refuses_an_event_it_cannot_tell(payload, flag, outcome):
    with pytest.raises(BadEvent) as raised:
        contract("copilot").identify(payload, flag)
    assert raised.value.outcome == outcome


@pytest.mark.parametrize("host", ["claude-code", "codex", "copilot", "cursor"])
def test_each_host_has_its_contract(host):
    module = contract(host)
    assert module.NAME == host
    for name in ("EVENTS", "identify", "hint", "handle", "fail_closed", "unchecked"):
        assert hasattr(module, name), name


@pytest.mark.parametrize("host", ["", "claude", "Codex", "vscode"])
def test_an_unknown_host_is_refused(host):
    with pytest.raises(ValueError, match="^Unknown host$"):
        contract(host)
