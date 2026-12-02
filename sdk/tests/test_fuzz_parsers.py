"""Fuzzing the event parsers (WS1.4b): every host's hook event and protocol v1.

Hypothesis feeds each host's hook, in process, arbitrary bytes and mutated host event
fixtures (values replaced by arbitrary JSON, keys dropped or added, event names changed,
text fields carrying a planted credential and a planted marker), and feeds protocol v1
arbitrary bytes and mutated requests. For every input:

- nothing raises: the hook returns 0 or 2, protocol v1 answers or raises ProtocolError;
- stdout is exactly one JSON object (the hook) or one response line or nothing (protocol);
- an input the hook cannot decide (exit 2) gets a blocking answer wherever the event can
  block (docs/spec/decision-table.json), the generic block when the event is unknown;
- the planted credential never appears in stdout or stderr, and the planted marker appears
  only inside the fields that carry the tool output back (``updatedToolOutput``,
  ``modifiedResult``, ``updated_mcp_tool_output``, Codex's post-tool ``reason``) or the
  protocol's ``text``.

Fixed seed and example count in CI (GT_FUZZ_EXAMPLES, default 150 per target, seed from
gates/thresholds.toml); the nightly run sets GT_FUZZ_EXAMPLES high and GT_FUZZ_SEED to the
run's number, so each night explores new inputs.
"""

from __future__ import annotations

import io
import json
import os
import random
import string
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, seed, settings
from hypothesis import strategies as st

from guardtrellis import cli, protocol

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "fixtures" / "hosts"
TABLE = json.loads((REPO / "docs" / "spec" / "decision-table.json").read_text(encoding="utf-8"))
_GATE = tomllib.loads((REPO / "gates" / "thresholds.toml").read_text(encoding="utf-8"))
SEED = int(os.environ.get("GT_FUZZ_SEED") or _GATE["property_tests"]["seed"])
EXAMPLES = int(os.environ.get("GT_FUZZ_EXAMPLES") or 150)
FUZZ = settings(
    max_examples=EXAMPLES,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
HOSTS = ("claude-code", "codex", "copilot", "cursor")
# A GitHub token shape and a marker, made per run; neither is stored anywhere.
TOKEN = "ghp_" + "".join(random.SystemRandom().choice(string.ascii_letters) for _ in range(36))
MARKER = "fz" + "".join(random.SystemRandom().choice(string.ascii_lowercase) for _ in range(18))
PLANTED = (f" {TOKEN} ", f" {MARKER} ", f"x {TOKEN} {MARKER}", MARKER, f"TOKEN={TOKEN}\n")
# Where a host may carry (redacted) tool output back to the model.
CARRIERS = ("updatedToolOutput", "modifiedResult", "updated_mcp_tool_output")


def _fixtures() -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {host: [] for host in HOSTS}
    for path in sorted(FIXTURES.glob("*/*.json")):
        fixture = json.loads(path.read_text(encoding="utf-8"))
        found[fixture["host"]].append(fixture)
    return found


FIXTURE_EVENTS = _fixtures()


@pytest.fixture(scope="module", autouse=True)
def _isolated_home(tmp_path_factory: pytest.TempPathFactory) -> Any:
    home = tmp_path_factory.mktemp("fuzz-home")
    with pytest.MonkeyPatch.context() as patch:
        for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"):
            patch.setenv(key, str(home))
        for key, sub in (("XDG_CONFIG_HOME", "c"), ("XDG_STATE_HOME", "s"), ("XDG_DATA_HOME", "d")):
            patch.setenv(key, str(home / sub))
        patch.chdir(home)
        yield


def _hook(host: str, data: bytes, *flags: str) -> tuple[int, bytes, bytes]:
    stdin, stdout, stderr = io.BytesIO(data), io.BytesIO(), io.BytesIO()
    wrappers = (
        io.TextIOWrapper(stdin, encoding="utf-8"),
        io.TextIOWrapper(stdout, encoding="utf-8", write_through=True),
        io.TextIOWrapper(stderr, encoding="utf-8", write_through=True),
    )
    saved = sys.stdin, sys.stdout, sys.stderr
    sys.stdin, sys.stdout, sys.stderr = wrappers
    try:
        status = cli.main(["hook", host, "--protocol", "1", *flags])
        return status, stdout.getvalue(), stderr.getvalue()
    finally:
        sys.stdin, sys.stdout, sys.stderr = saved


def _without_carriers(value: Any, host: str, event: str | None) -> Any:
    """The response minus the fields that legitimately carry tool output text back."""
    if isinstance(value, dict):
        kept = {}
        for key, item in value.items():
            if key in CARRIERS:
                continue
            if key == "reason" and host == "codex" and event == "PostToolUse":
                continue  # Codex's redaction is a block whose reason is the masked output
            kept[key] = _without_carriers(item, host, event)
        return kept
    if isinstance(value, list):
        return [_without_carriers(item, host, event) for item in value]
    return value


BLOCKING = (
    lambda out: out.get("decision") == "block",
    lambda out: (out.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny",
    lambda out: "updatedToolOutput" in (out.get("hookSpecificOutput") or {}),
    lambda out: out.get("permissionDecision") == "deny",
    lambda out: "modifiedResult" in out,
    lambda out: out.get("continue") is False,
    lambda out: out.get("permission") == "deny",
    lambda out: "updated_mcp_tool_output" in out,
)


def _event_key(host: str, payload: Any, flag: str | None) -> str | None:
    """The decision-table key the hook would see for a payload, if it can tell."""
    if host == "copilot":
        return flag
    if not isinstance(payload, dict) or not isinstance(payload.get("hook_event_name"), str):
        return None
    name = payload["hook_event_name"]
    if host == "claude-code" and name == "PreToolUse" and payload.get("tool_name") == "Read":
        return "PreToolUse:Read"
    if host == "cursor" and name == "postToolUse":
        tool = payload.get("tool_name")
        return "postToolUse:mcp" if isinstance(tool, str) and tool.startswith("MCP:") else name
    return name


def _check_hook(host: str, data: bytes, payload: Any, flag: str | None) -> None:
    flags = ("--event", flag) if flag else ()
    status, out, err = _hook(host, data, *flags)
    assert status in (0, 2), status
    assert out.endswith(b"\n") and out.count(b"\n") == 1, "stdout is not one line"
    response = json.loads(out)
    assert isinstance(response, dict)
    assert TOKEN.encode() not in out + err, "the planted credential was echoed"
    event = _event_key(host, payload, flag)
    assert MARKER.encode() not in err
    rest = json.dumps(_without_carriers(response, host, event))
    assert MARKER not in rest, "planted text outside the fields that carry output"
    if status == 2:
        spec = TABLE["host_events"].get(host, {}).get(event or "")
        if spec is None or "block" in spec["can"] or "redact" in spec["can"]:
            assert any(shape(response) for shape in BLOCKING), "undecided but not blocked"


# --- Strategies ------------------------------------------------------------------------------

_SCALARS = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**63), max_value=2**63)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=40)
    | st.sampled_from(PLANTED)
)
JSON_VALUES = st.recursive(
    _SCALARS,
    lambda children: (
        st.lists(children, max_size=4)
        | st.dictionaries(st.text(max_size=12) | st.sampled_from(PLANTED), children, max_size=4)
    ),
    max_leaves=12,
)
EVENT_NAMES = st.sampled_from(
    sorted({e.split(":")[0] for events in TABLE["host_events"].values() for e in events})
    + ["", "Unknown", "postToolUse", "PreToolUse", MARKER]
)


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    found = [prefix]
    if isinstance(value, dict):
        for key, item in value.items():
            found += _paths(item, (*prefix, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found += _paths(item, (*prefix, index))
    return found


def _set(value: Any, path: tuple[Any, ...], new: Any) -> Any:
    if not path:
        return new
    head, rest = path[0], path[1:]
    if isinstance(value, dict):
        return {**value, head: _set(value[head], rest, new)}
    copy = list(value)
    copy[head] = _set(copy[head], rest, new)
    return copy


@st.composite
def mutated_events(draw: st.DrawFn, host: str) -> tuple[Any, str | None]:
    fixture = draw(st.sampled_from(FIXTURE_EVENTS[host]))
    payload: Any = json.loads(json.dumps(fixture["payload"]))
    for _ in range(draw(st.integers(0, 4))):
        paths = _paths(payload)
        path = draw(st.sampled_from(paths))
        how = draw(st.sampled_from(("replace", "plant", "drop", "add", "rename-event")))
        if how == "replace":
            payload = _set(payload, path, draw(JSON_VALUES))
        elif how == "plant":
            payload = _set(payload, path, draw(st.sampled_from(PLANTED)))
        elif how == "drop" and path and isinstance(payload, dict):
            parent = path[:-1]
            target = payload
            for step in parent:
                target = target[step]
            if isinstance(target, dict) and path[-1] in target:
                payload = _set(payload, parent, {k: v for k, v in target.items() if k != path[-1]})
        elif how == "add" and isinstance(payload, dict):
            payload = {**payload, draw(st.text(max_size=12)): draw(JSON_VALUES)}
        elif how == "rename-event" and isinstance(payload, dict):
            payload = {**payload, "hook_event_name": draw(EVENT_NAMES)}
    flag = None
    if host == "copilot":
        flag = draw(st.sampled_from([fixture["event"].split(":")[0], "preToolUse", MARKER]))
    return payload, flag


# --- Hook targets ----------------------------------------------------------------------------


@pytest.mark.parametrize("host", HOSTS)
@seed(SEED)
@FUZZ
@given(data=st.binary(max_size=600) | st.sampled_from([b"", b"{", b"[]", b"null", b"\xff\xfe"]))
def test_arbitrary_bytes_never_escape_and_fail_closed(host, data):
    flag = "preToolUse" if host == "copilot" else None
    _check_hook(host, data, None, flag)


@pytest.mark.parametrize("host", HOSTS)
@seed(SEED)
@FUZZ
@given(data=st.data())
def test_mutated_host_events_never_escape_leak_or_fail_open(host, data):
    payload, flag = data.draw(mutated_events(host))
    encoded = json.dumps(payload).encode()
    if data.draw(st.booleans()):  # also as the host might send it: a BOM, CRLF, padding
        encoded = data.draw(st.sampled_from([b"\xef\xbb\xbf", b"", b"  \r\n"])) + encoded
    _check_hook(host, encoded, payload, flag)


# --- Protocol v1 -----------------------------------------------------------------------------

REQUEST = {
    "text": "hello",
    "stage": "input",
    "profile": "secrets",
    "formattedPhones": False,
    "connectionStrings": False,
    "stripeKeys": False,
    "literals": [],
}


def _check_protocol(raw: bytes) -> None:
    try:
        line = protocol.handle(raw)
    except protocol.ProtocolError:
        return  # a malformed request: nothing is written, exit 2
    assert line.endswith(b"\n") and line.count(b"\n") == 1
    response = protocol.parse_response(line)  # what an arm reads must parse
    assert TOKEN.encode() not in line, "the planted credential was echoed"
    if response.action not in ("allow", "warn"):
        assert MARKER not in json.dumps({**json.loads(line), "text": None})
    value = json.loads(line)
    assert MARKER not in json.dumps({key: v for key, v in value.items() if key != "text"})


@seed(SEED)
@FUZZ
@given(raw=st.binary(max_size=800))
def test_protocol_arbitrary_bytes_answer_or_refuse(raw):
    _check_protocol(raw)


@seed(SEED)
@FUZZ
@given(data=st.data())
def test_protocol_mutated_requests_answer_or_refuse_without_leaking(data):
    request: Any = dict(REQUEST)
    for _ in range(data.draw(st.integers(0, 4))):
        key = data.draw(st.sampled_from([*REQUEST, "schema", "toolName", "allowedToolName", "x"]))
        how = data.draw(st.sampled_from(("replace", "plant", "drop")))
        if how == "replace":
            request[key] = data.draw(JSON_VALUES)
        elif how == "plant":
            request[key] = data.draw(st.sampled_from(PLANTED))
        else:
            request.pop(key, None)
    _check_protocol(json.dumps(request).encode())


@seed(SEED)
@FUZZ
@given(raw=st.binary(max_size=400) | JSON_VALUES.map(lambda v: json.dumps(v).encode()))
def test_the_client_parser_reads_or_refuses_any_response(raw):
    try:
        protocol.parse_response(raw)
    except protocol.ProtocolError:
        pass


def test_the_checks_catch_a_hook_that_echoes_its_event(monkeypatch):
    # The fuzz properties have teeth: a reason that quotes the prompt fails them.
    from guardtrellis.hooks import claude_code

    def echoing(ctx: Any, payload: Any) -> Any:
        response, verdict = original(ctx, payload)
        return {**response, "reason": str(payload.get("prompt"))}, verdict

    original = claude_code.handle
    monkeypatch.setattr(claude_code, "handle", echoing)
    event = dict(FIXTURE_EVENTS["claude-code"][0]["payload"])
    event.update(hook_event_name="UserPromptSubmit", prompt=f"hello {MARKER}")
    with pytest.raises(AssertionError, match="planted text"):
        _check_hook("claude-code", json.dumps(event).encode(), event, None)


@pytest.mark.parametrize("field", ["toolResult", "tool_result"])
@pytest.mark.parametrize(
    "result_type",
    [f" {TOKEN} ", "correct-horse-battery-staple", MARKER, "failure", "success", 7],
)
def test_copilot_always_answers_success_and_never_echoes_the_result_type(field, result_type):
    # Copilot honours modifiedResult only with resultType "success" (GitHub's CLI hooks
    # reference: "Must have resultType: "success""; "failure" routes the result on to
    # postToolUseFailure). The event's own value is never echoed: a credential, a
    # passphrase or the marker put there came back before (fuzzing, then the WS1.4b review).
    fixture = "postToolUse" if field == "toolResult" else "postToolUse.snake_case"
    path = FIXTURES / "copilot" / f"{fixture}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))["payload"]
    keys = ("resultType", "textResultForLlm")
    if field == "tool_result":
        keys = ("result_type", "text_result_for_llm")
    for text in (f"TOKEN={TOKEN}", 7):  # redacted, and undecidable (a wrong type)
        event = {**payload, field: {keys[0]: result_type, keys[1]: text}}
        _check_hook("copilot", json.dumps(event).encode(), event, "postToolUse")
        status, out, _ = _hook("copilot", json.dumps(event).encode(), "--event", "postToolUse")
        assert json.loads(out)["modifiedResult"] == {
            "resultType": "success",
            "textResultForLlm": json.loads(out)["modifiedResult"]["textResultForLlm"],
        }
        echoed = json.loads(out)["modifiedResult"]["textResultForLlm"]
        assert MARKER not in echoed and "horse" not in echoed and TOKEN not in echoed


def test_copilot_answers_success_when_the_payload_contradicts_the_event():
    from guardtrellis.hooks import copilot

    both = copilot.fail_closed_either("cannot tell", {"toolName": "bash"})
    assert both["modifiedResult"]["resultType"] == "success"
    assert both["permissionDecision"] == "deny"
