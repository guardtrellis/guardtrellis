"""The finding cap in tool output: within it every key is masked on its own; past it the
window that overflowed is masked whole, or the output withheld (PR 148 acceptance, A12).

decision-table.json says ``over_cap`` on ``tool_output`` is ``redact`` (agent-default,
secrets, privacy) and ``warn`` (audit). Each test plants Google API keys (``secret_weak``)
with a marker before each and searches the whole answer for every key (none may appear).
At 255 and 256 keys every marker survives and every key is its own placeholder; past the
cap (int fix 3, bug B, reversed by the owners in A12) no marker of the overflowing window
survives either: it is masked whole, or the output is withheld.
"""

from __future__ import annotations

import base64
import json
import random
import string
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis import _secret_formats, audit
from guardtrellis.guard import MAX_FINDINGS

ALPHABET = string.ascii_letters + string.digits + "_-"
MARKER = "kept-marker-"
IN_LIMIT = [MAX_FINDINGS - 1, MAX_FINDINGS]
COUNTS = [MAX_FINDINGS + 1, 300, 5000]


def keys(count: int) -> list[str]:
    rng = random.SystemRandom()
    # Generated at run time so no credential-shaped literal is committed.
    return ["AIza" + "".join(rng.choice(ALPHABET) for _ in range(35)) for _ in range(count)]


def lines(found: list[str]) -> str:
    return "\n".join(f"{MARKER}{index} GOOGLE_API_KEY={key}" for index, key in enumerate(found))


def payload(host: str, event: str, output: Any) -> dict[str, Any]:
    base = load_fixture(f"{host}/{event}.json")["payload"]
    if host == "claude-code":
        return {**base, "tool_name": "mcp__files__read", "tool_response": output}
    if host == "codex":
        return {**base, "tool_response": output}
    if host == "copilot":
        result = {"resultType": "success", "textResultForLlm": output}
        return {**base, "toolResult": result}
    text = output if isinstance(output, str) else json.dumps(output)
    return {**base, "tool_output": text}


# host -> (fixture name, --event, where the redacted output is in the answer)
HOSTS = {
    "claude-code": ("PostToolUse", "PostToolUse"),
    "codex": ("PostToolUse", "PostToolUse"),
    "copilot": ("postToolUse", "postToolUse"),
    "cursor": ("postToolUse__mcp", "postToolUse"),
}


def delivered(host: str, answer: dict[str, Any]) -> str:
    """What the model sees instead of the output, as text."""
    if host == "claude-code":
        return json.dumps(answer["hookSpecificOutput"]["updatedToolOutput"])
    if host == "codex":
        assert answer["decision"] == "block"
        return str(answer["reason"])
    if host == "copilot":
        return str(answer["modifiedResult"]["textResultForLlm"])
    return json.dumps(answer["updated_mcp_tool_output"])


def check(host: str, status: int, raw: str, planted: list[str], *, masks: int) -> None:
    """Within the cap: every marker survives and every key became its own placeholder."""
    assert status == 0, raw[-300:]
    assert not [key for key in planted if key in raw], "a planted key reached the answer"
    answer = json.loads(raw)
    shown = delivered(host, answer)
    assert "withheld" not in shown, "redaction within the cap withheld the whole output"
    assert all(f"{MARKER}{index} " in shown for index in range(len(planted)))
    assert shown.count("[SECRET]") == masks


def check_over(host: str, status: int, raw: str, planted: list[str]) -> str:
    """Past the cap: the overflowing window is masked whole or the output withheld, so no
    key and no marker of it reaches the model. Returns what the model sees."""
    assert status == 0, raw[-300:]
    assert not [key for key in planted if key in raw], "a planted key reached the answer"
    shown = delivered(host, json.loads(raw))
    assert MARKER not in shown, "past the cap the output was redacted key by key"
    return shown


def run_output(inprocess: Any, host: str, output: Any, *extra: str) -> tuple[int, str]:
    name, event = HOSTS[host]
    if host == "claude-code" and isinstance(output, str):
        output = {"content": [{"type": "text", "text": output}]}
    status, streams = inprocess(host, payload(host, name, output), *extra, event=event)
    return status, streams.stdout.getvalue().decode()


@pytest.mark.parametrize("count", IN_LIMIT)
@pytest.mark.parametrize("host", sorted(HOSTS))
def test_within_the_cap_tool_output_is_redacted_key_by_key(inprocess, host, count):
    planted = keys(count)
    status, raw = run_output(inprocess, host, lines(planted))
    check(host, status, raw, planted, masks=count)


@pytest.mark.parametrize("count", COUNTS)
@pytest.mark.parametrize("host", sorted(HOSTS))
def test_past_the_cap_the_overflowing_window_is_masked_whole_or_withheld(inprocess, host, count):
    planted = keys(count)
    status, raw = run_output(inprocess, host, lines(planted))
    shown = check_over(host, status, raw, planted)
    # Claude Code checks the output's shape, so the masked text block is withheld; the
    # other hosts carry the masked window.
    assert ("withheld" in shown) == (host == "claude-code"), shown[:200]


@pytest.mark.parametrize("count", COUNTS)
@pytest.mark.parametrize("host", ["claude-code", "cursor"])
def test_over_cap_structured_mcp_output_is_withheld(inprocess, host, count):
    """MCP output that is also structured JSON: the text block, a structured copy of it,
    and the keys split across two more leaves. The whole is masked by window and the leaves
    key by key, so they differ and the output is withheld."""
    planted = keys(count)
    text = lines(planted)
    half = count // 2
    output = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": {
            "first": lines(planted[:half]),
            "rest": [lines(planted[half:])],
            "count": count,
        },
    }
    status, raw = run_output(inprocess, host, output)
    assert "withheld" in check_over(host, status, raw, planted)


@pytest.mark.parametrize("host", ["claude-code", "cursor"])
def test_over_cap_across_leaves_none_of_which_is_over_it_is_withheld(inprocess, host):
    """The whole output is over the cap, but each leaf is under it: the leaves cannot stand
    for the whole masked by window, so the output is withheld."""
    planted = keys(MAX_FINDINGS + 44)
    third = len(planted) // 3
    parts = [planted[:third], planted[third : 2 * third], planted[2 * third :]]
    output = {"content": [{"type": "text", "text": lines(part)} for part in parts]}
    status, raw = run_output(inprocess, host, output)
    assert "withheld" in check_over(host, status, raw, planted)


def test_a_finding_across_leaves_past_the_cap_still_blocks(inprocess):
    """A finding only the joined leaves show (here a private key split over two leaves)
    cannot be masked leaf by leaf, cap or not: the output is withheld."""
    planted = keys(300)
    begin = "-----BEGIN RSA PRIVATE KEY-----"
    body = "".join(random.SystemRandom().choice(string.ascii_letters) for _ in range(64))
    end = "-----END RSA PRIVATE KEY-----"
    output = {
        "content": [
            {"type": "text", "text": lines(planted)},
            {"type": "text", "text": f"{begin}\n{body}"},
            {"type": "text", "text": f"{body}\n{end}"},
        ]
    }
    status, streams = inprocess(
        "claude-code", payload("claude-code", "PostToolUse", output), event="PostToolUse"
    )
    raw = streams.stdout.getvalue().decode()
    assert status == 0 and body not in raw
    assert not [key for key in planted if key in raw]


@pytest.mark.parametrize("policy", ["secrets", "privacy"])
def test_every_redacting_policy_masks_past_the_cap(inprocess, policy):
    planted = keys(300)
    status, raw = run_output(inprocess, "codex", lines(planted), "--policy", policy)
    assert "[SECRET]" in check_over("codex", status, raw, planted)


def test_audit_only_warns_past_the_cap(inprocess):
    planted = keys(300)
    output = {"content": [{"type": "text", "text": lines(planted)}]}
    status, streams = inprocess(
        "claude-code",
        payload("claude-code", "PostToolUse", output),
        "--policy",
        "audit",
        event="PostToolUse",
    )
    answer = json.loads(streams.stdout.getvalue())
    assert status == 0
    assert "updatedToolOutput" not in answer["hookSpecificOutput"]
    assert "over_cap" in answer["systemMessage"]
    assert not [key for key in planted if key in streams.stdout.getvalue().decode()]


def test_a_one_string_output_is_decided_once():
    """Review 2 (N2): an output that is one string, with no keys, is the whole the first
    decision already covers; deciding it again doubled the time and memory past the cap."""
    from guardtrellis import engine
    from guardtrellis.hooks._base import Context, check_output

    calls: list[str] = []

    def decide(text: str, **options: Any) -> Any:
        calls.append(text)
        return engine.decide(text, policy="privacy", **options)

    ctx = Context(
        host="claude-code",
        event="PostToolUse",
        policy="privacy",
        decide_text=decide,
        resolve_classes=lambda classes, **options: "redact",
    )
    planted = keys(300)
    verdict = check_output(ctx, lines(planted))
    assert verdict.redacted and len(calls) == 1
    assert not [key for key in planted if key in verdict.replacement]
    calls.clear()
    verdict = check_output(ctx, {"text": lines(planted)})
    # One leaf: "text: ..." is the whole too. Masked by window it loses its key, so the
    # output is withheld (A12).
    assert verdict.blocked and len(calls) == 1
    calls.clear()
    verdict = check_output(ctx, {"text": lines(planted), "note": "done"})
    # The whole, then each leaf; past the cap a leaf masked by window cannot stand for the
    # whole, so the output is withheld (A12).
    assert verdict.blocked and not verdict.redacted and len(calls) >= 2


def decoys(count: int = _secret_formats.MAX_ENCODED_CANDIDATES + 5) -> str:
    """Encoded runs that decode to harmless text, one per line: more than the encoded pass
    decodes, so it stops early and notes ``coverage_partial_encoded``."""
    rng = random.Random(9)
    return "\n".join(
        "note: "
        + base64.b64encode(
            ("release notes for build " + "".join(rng.choice(ALPHABET) for _ in range(12))).encode()
        ).decode()
        for _ in range(count)
    )


@pytest.mark.parametrize("count", [MAX_FINDINGS - 1, MAX_FINDINGS + 1])
@pytest.mark.parametrize(
    ("host", "name", "event"),
    [
        ("claude-code", "UserPromptSubmit", "UserPromptSubmit"),
        ("codex", "PostToolUse", "PostToolUse"),
    ],
)
def test_partial_coverage_is_reported_at_the_cap_in_the_answer_and_the_audit(
    inprocess, host, name, event, count
):
    """A09: past the cap the encoded pass's partial-coverage note still reaches the
    hook's answer and the audit record, next to ``over_cap``."""
    planted = keys(count)
    text = decoys() + "\n" + lines(planted)
    base = load_fixture(f"{host}/{name}.json")["payload"]
    body = {**base, "prompt": text} if name == "UserPromptSubmit" else payload(host, name, text)
    status, streams = inprocess(host, body, event=event)
    raw = streams.stdout.getvalue().decode()
    assert status == 0 and not [key for key in planted if key in raw]
    assert "coverage_partial_encoded (1)" in raw
    assert ("over_cap (1)" in raw) == (count > MAX_FINDINGS)
    codes = audit.last_records(1)[-1].to_dict()["codes"]
    assert codes.get("coverage_partial_encoded") == 1
    assert codes.get("over_cap") == (1 if count > MAX_FINDINGS else None)
