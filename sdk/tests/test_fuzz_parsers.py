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
from guardtrellis.hooks import _shapes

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
# A GitHub token shape and a marker, made from the seed, so a nightly failure reproduces
# from GT_FUZZ_SEED alone; neither is stored anywhere.
_PLANT_RNG = random.Random(SEED)
TOKEN = "ghp_" + "".join(_PLANT_RNG.choice(string.ascii_letters) for _ in range(36))
MARKER = "fz" + "".join(_PLANT_RNG.choice(string.ascii_lowercase) for _ in range(18))
# A second token and a private key's body, for the explicit withheld-answer tests (int-fix 4).
TOKEN_B = "ghp_" + "".join(_PLANT_RNG.choice(string.ascii_letters) for _ in range(36))
PEM_BODY = "".join(_PLANT_RNG.choice(string.ascii_letters + string.digits) for _ in range(64))
PLANTED = (f" {TOKEN} ", f" {MARKER} ", f"x {TOKEN} {MARKER}", MARKER, f"TOKEN={TOKEN}\n")
# A card number written as a float, and a key of letters only: what a withheld answer
# kept unscanned before the WS1.4b review (S4).
CARD = "4111111111111111"
KEY = "Mk" + MARKER
SHAPED = (
    {"type": MARKER},
    {"status": MARKER},
    {"mode": MARKER},
    {"codeText": MARKER},
    {"resultType": MARKER},
    {"bytes": float(CARD)},
    {"amount": float(CARD)},
    {KEY: True},
    {"stdout": f"TOKEN={TOKEN}", "type": MARKER, KEY: float(CARD)},
)
# Where a host may carry tool output back to the model.
CARRIERS = ("updatedToolOutput", "modifiedResult", "updated_mcp_tool_output")
WITHHELD = "GuardTrellis withheld this tool output"
# The keys a withheld answer may hold: the closed set, and Copilot's own envelope.
WITHHELD_KEYS = _shapes.KNOWN_KEYS | {"resultType", "textResultForLlm"}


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


def _split_carriers(value: Any, host: str, event: str | None, carried: list[Any]) -> Any:
    """The response without the fields that carry tool output back, which go to
    ``carried``."""
    if isinstance(value, dict):
        kept = {}
        for key, item in value.items():
            if key in CARRIERS:
                carried.append(item)
                continue
            if key == "reason" and host == "codex" and event == "PostToolUse":
                carried.append(item)  # Codex's redaction is a block whose reason is the copy
                continue
            kept[key] = _split_carriers(item, host, event, carried)
        return kept
    if isinstance(value, list):
        return [_split_carriers(item, host, event, carried) for item in value]
    return value


def _check_carrier(carrier: Any) -> None:
    """Tool output carried back. A withheld answer (a notice in the output's place) holds
    nothing from the event: no planted text in any key or value, no long number. A
    redaction holds the output's own scanned leaves and scanned keys, with findings
    masked; the credential is checked everywhere, the marker (not a secret) is allowed."""
    text = json.dumps(carrier)
    if WITHHELD in text:
        assert MARKER not in text, "planted text in a withheld answer"
        assert CARD not in text, "a long number in a withheld answer"
        # Nor any key of the original's own, at any depth, even one that scans clean.
        assert _object_keys(carrier) <= WITHHELD_KEYS, "a key of the original was withheld"


def _object_keys(value: Any) -> set[str]:
    found: set[str] = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            found.update(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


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
        viewer = isinstance(payload, dict) and (
            payload.get("toolName") in ("view", "Read")
            or payload.get("tool_name") in ("view", "Read")
        )
        return "preToolUse:view" if flag == "preToolUse" and viewer else flag
    if not isinstance(payload, dict) or not isinstance(payload.get("hook_event_name"), str):
        return None
    name = payload["hook_event_name"]
    if host == "codex" and name == "PreToolUse" and payload.get("tool_name") == "view_image":
        return "PreToolUse:view_image"
    if host == "claude-code" and name == "PreToolUse" and payload.get("tool_name") == "Read":
        return "PreToolUse:Read"
    if host == "cursor" and name == "postToolUse":
        tool = payload.get("tool_name")
        return "postToolUse:mcp" if isinstance(tool, str) and tool.startswith("MCP:") else name
    return name


def _check_hook(
    host: str, data: bytes, payload: Any, flag: str | None, *extra: str
) -> dict[str, Any]:
    flags = ("--event", flag, *extra) if flag else extra
    status, out, err = _hook(host, data, *flags)
    assert status in (0, 2), status
    assert out.endswith(b"\n") and out.count(b"\n") == 1, "stdout is not one line"
    response = json.loads(out)
    assert isinstance(response, dict)
    for planted in (TOKEN, TOKEN_B, PEM_BODY):
        assert planted.encode() not in out + err, "a planted credential was echoed"
    event = _event_key(host, payload, flag)
    assert MARKER.encode() not in err
    carried: list[Any] = []
    rest = json.dumps(_split_carriers(response, host, event, carried))
    assert MARKER not in rest, "planted text outside the fields that carry output"
    for carrier in carried:
        _check_carrier(carrier)
    if status == 2:
        spec = TABLE["host_events"].get(host, {}).get(event or "")
        if spec is None or "block" in spec["can"] or "redact" in spec["can"]:
            assert any(shape(response) for shape in BLOCKING), "undecided but not blocked"
    return response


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
        how = draw(st.sampled_from(("replace", "plant", "shape", "drop", "add", "rename-event")))
        if how == "shape":
            payload = _set(payload, path, draw(st.sampled_from(SHAPED)))
        elif how == "replace":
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


# Output events made undecidable by a broken sibling field, so the answer withholds the
# output: the carrier must then hold nothing from it (S4 of the WS1.4b review).
WITHHELD_EVENTS = {
    "claude-code": ("PostToolUse", "tool_response", {"tool_input": "x"}),
    "codex": ("PostToolUse", "tool_response", {"tool_input": "x"}),
    "cursor": ("postToolUse:mcp", "tool_output", {"tool_name": 5}),
}
_SHAPE_KEYS = [KEY, "type", "status", "mode", "codeText", "kind", "bytes", "stdout", "content"]
_SHAPE_VALUES = [MARKER, f" {MARKER} ", float(CARD), int(CARD), True, None, "text", 3]
OUTPUTS = st.recursive(
    st.sampled_from(SHAPED) | JSON_VALUES,
    lambda children: (
        st.lists(children, max_size=3)
        | st.dictionaries(
            st.sampled_from(_SHAPE_KEYS), st.sampled_from(_SHAPE_VALUES) | children, max_size=4
        )
    ),
    max_leaves=10,
)


@pytest.mark.parametrize("host", sorted(WITHHELD_EVENTS))
@seed(SEED)
@FUZZ
@given(output=OUTPUTS)
def test_withheld_output_never_carries_the_event_back(host, output):
    event_key, field, broken = WITHHELD_EVENTS[host]
    fixture = next(f for f in FIXTURE_EVENTS[host] if f["event"] == event_key)
    payload = {**fixture["payload"], **broken}
    payload[field] = json.dumps(output) if host == "cursor" else output
    _check_hook(host, json.dumps(payload).encode(), payload, None)


# --- Int-fix 4: keys in withheld and redacted output, as explicit examples -------------------
#
# The fuzz run above found a withheld Claude Code answer that kept a nested key carrying the
# marker ({"filePath": "[withheld…]", "type": {" <marker> ": null}}): keys that scanned
# clean were kept. These examples make that deterministic for every host that carries
# output back, at several depths, under each way an answer is withheld.

MARKED_OUTPUTS = [
    {"filePath": "/p", "type": {f" {MARKER} ": None}},  # the fuzz finding
    {"type": {KEY: {f" {MARKER} ": [True, {MARKER: None}]}}, "content": "x"},
    {"content": [{KEY: None}, {f" {MARKER} ": False}, {"type": "text", "text": "x"}]},
    {f" {MARKER} ": {"type": "text"}, "stdout": "x", "file": {KEY: 3}},
]
PEM_HEADER = "-----BEGIN PRIVATE KEY-----"
# What makes a decided output withheld rather than redacted: two keys that are the same
# once masked; a key block that starts in a key and ends in its value.
WITHHOLDING = {
    "clash": {TOKEN: 1, TOKEN_B: 2},
    "key-and-value": {PEM_HEADER: f"{PEM_BODY}\n-----END PRIVATE KEY-----"},
}
OUTPUT_EVENTS = {
    # host: (fixture event, field, how the output is written, overrides)
    "claude-code": ("PostToolUse", "tool_response", None, {}),
    "claude-code-mcp": ("PostToolUse", "tool_response", None, {"tool_name": "mcp__kv__get"}),
    "codex": ("PostToolUse", "tool_response", None, {}),
    "cursor": ("postToolUse:mcp", "tool_output", json.dumps, {}),
}


def _output_event(name: str, output: Any, **broken: Any) -> tuple[str, dict[str, Any]]:
    event_key, field, encode, overrides = OUTPUT_EVENTS[name]
    host = name.removesuffix("-mcp")
    fixture = next(f for f in FIXTURE_EVENTS[host] if f["event"] == event_key)
    payload = {**fixture["payload"], **overrides, **broken}
    payload[field] = encode(output) if encode else output
    return host, payload


def _withheld(response: dict[str, Any], host: str) -> bool:
    carried: list[Any] = []
    _split_carriers(response, host, "PostToolUse", carried)
    return any(WITHHELD in json.dumps(item) for item in carried)


@pytest.mark.parametrize("name", sorted(OUTPUT_EVENTS))
@pytest.mark.parametrize("why", sorted(WITHHOLDING))
@pytest.mark.parametrize("output", MARKED_OUTPUTS, ids=range(len(MARKED_OUTPUTS)))
def test_a_decided_withheld_answer_carries_no_key_of_the_output(name, why, output):
    host, payload = _output_event(name, {**output, **WITHHOLDING[why]})
    response = _check_hook(host, json.dumps(payload).encode(), payload, None)
    assert _withheld(response, host), "the example must withhold the output"


@pytest.mark.parametrize("name", sorted(OUTPUT_EVENTS))
@pytest.mark.parametrize("output", MARKED_OUTPUTS, ids=range(len(MARKED_OUTPUTS)))
def test_an_undecidable_withheld_answer_carries_no_key_of_the_output(name, output):
    broken = {"tool_name": 5} if name == "cursor" else {"tool_input": "x"}
    host, payload = _output_event(name, output, **broken)
    response = _check_hook(host, json.dumps(payload).encode(), payload, None)
    assert _withheld(response, host), "the example must withhold the output"


@pytest.mark.parametrize("name", [*sorted(OUTPUT_EVENTS), "copilot"])
@pytest.mark.parametrize("held", [None, True, False, 3, "x", {}, [], {"type": "text"}])
@pytest.mark.parametrize("depth", [0, 1, 3])
def test_a_credential_in_a_key_is_masked_whatever_the_key_holds(name, held, depth):
    """A key is scanned and masked like a value. One that held null, true or false was not
    scanned at all before int-fix 4, so the hook allowed the output and the host showed it."""
    output: Any = {TOKEN: held, "content": f"x {MARKER}"}
    for _ in range(depth):
        output = {"content": [output], f" {MARKER} ": None}
    if name == "copilot":
        fixture = next(f for f in FIXTURE_EVENTS["copilot"] if f["event"] == "postToolUse")
        payload = {**fixture["payload"]}
        payload["toolResult"] = {"resultType": "success", "textResultForLlm": json.dumps(output)}
        response = _check_hook("copilot", json.dumps(payload).encode(), payload, "postToolUse")
        assert "[SECRET]" in response["modifiedResult"]["textResultForLlm"]
        return
    host, payload = _output_event(name, output)
    response = _check_hook(host, json.dumps(payload).encode(), payload, None)
    carried: list[Any] = []
    _split_carriers(response, host, "PostToolUse", carried)
    assert carried and not _withheld(response, host), "the output must be redacted"
    assert "[SECRET]" in json.dumps(carried), "the key must be masked in place"
    assert MARKER in json.dumps(carried), "a redaction keeps what is clean"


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
    if TOKEN.encode() in line:
        # Only the audit policy returns text holding a credential: its own text, with the
        # credential reported, and never anywhere but in the text field.
        assert response.action == "warn" and response.findings, "the planted credential was echoed"
        assert TOKEN not in json.dumps({**json.loads(line), "text": None})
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


@pytest.mark.parametrize("result_type", ["failure", "correct-horse-battery-staple", MARKER])
def test_copilot_withheld_output_answers_success_too(monkeypatch, result_type):
    """Review N7 (M2): only the redaction path was held to "success"; output withheld whole
    (a finding the redaction cannot place) has its own path."""
    from guardtrellis.hooks import _base

    monkeypatch.setattr(_base, "_redacted", lambda ctx, decision: None)
    path = FIXTURES / "copilot" / "postToolUse.json"
    payload = json.loads(path.read_text(encoding="utf-8"))["payload"]
    text = f"TOKEN={TOKEN}"
    event = {**payload, "toolResult": {"resultType": result_type, "textResultForLlm": text}}
    _, out, _ = _hook("copilot", json.dumps(event).encode(), "--event", "postToolUse")
    modified = json.loads(out)["modifiedResult"]
    assert modified["textResultForLlm"].startswith("[GuardTrellis withheld this tool output")
    assert modified == {"resultType": "success", "textResultForLlm": modified["textResultForLlm"]}


def test_copilot_answers_success_when_the_payload_contradicts_the_event():
    from guardtrellis.hooks import copilot

    both = copilot.fail_closed_either("cannot tell", {"toolName": "bash"})
    assert both["modifiedResult"]["resultType"] == "success"
    assert both["permissionDecision"] == "deny"


# --- The oracle catches what the WS1.4b review found (S4) -------------------------------------


def _undecidable_output(shape: dict[str, Any]) -> dict[str, Any]:
    """A Claude Code PostToolUse it cannot decide (tool_input is not an object), so its
    answer withholds the output, which carries ``shape``."""
    event = dict(
        next(f for f in FIXTURE_EVENTS["claude-code"] if f["event"] == "PostToolUse")["payload"]
    )
    event.update(tool_name="Bash", tool_input="x", tool_response={"stdout": "hi", **shape})
    return event


@pytest.mark.parametrize(
    "shape,breaks,found",
    [
        # 1. a marker under an enum key, echoed as an enum value
        ({"type": MARKER}, "enum", "planted text in a withheld answer"),
        # 2. a card number written as a float, kept as a number
        ({"bytes": float(CARD)}, "numbers", "a long number in a withheld answer"),
        # 3. a key of letters only, kept unscanned
        ({KEY: True}, "keys", "planted text in a withheld answer"),
    ],
    ids=["enum-marker", "float-card", "letter-key"],
)
def test_the_oracle_catches_each_echo_the_review_found(monkeypatch, shape, breaks, found):
    from guardtrellis.hooks import _shapes

    event = _undecidable_output(shape)
    data = json.dumps(event).encode()
    _check_hook("claude-code", data, event, None)  # today: nothing comes back
    # Put back the rule that let it through, and the same event must fail the oracle.
    if breaks == "enum":
        monkeypatch.setattr(_shapes, "enum_value", lambda key, value: key in _shapes._ENUM_KEYS)
    elif breaks == "numbers":
        monkeypatch.setattr(_shapes, "long_number", lambda value: False)
    else:
        monkeypatch.setattr(_shapes, "safe_key", lambda key: True)
    with pytest.raises(AssertionError, match=found):
        _check_hook("claude-code", data, event, None)
