"""Editor protocol v1: wire format, and parity with the VS Code arm's runtime (WS1.2).

The parity cases send packets shaped exactly as guardtrellis-vscode's src/extension.ts builds
them (``{ ...options, text }`` through ``JSON.stringify``), expect the responses its
test/policy_test.py expects from runtime/policy.py, and check each response with a port of
src/policy.ts ``parseResult``, the arm's own acceptance check. Non-BMP characters exercise
the UTF-16 offsets. Set GT_VSCODE_RUNTIME to a checkout's runtime/policy.py to also compare
every response byte for byte with that bridge.
"""

from __future__ import annotations

import io
import json
import os
import random
import re
import string
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

import guardtrellis
from guardtrellis import Action, Finding, Result, Stage, protocol
from guardtrellis.guard import MAX_FINDINGS, capped_findings

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "docs" / "spec" / "protocol-v1.schema.json"
BRIDGE = os.environ.get("GT_VSCODE_RUNTIME")

ZWSP = chr(0x200B)
BOM = chr(0xFEFF)
GRIN = chr(0x1F600)  # outside the BMP: two UTF-16 code units
SCRIPT_X, SCRIPT_Y = chr(0x1D4B3), chr(0x1D4B4)
JAPANESE = "".join(map(chr, (0x3053, 0x3093, 0x306B, 0x3061, 0x306F)))
KEY = "-----BEGIN " + "PRIVATE KEY-----\nFICTIONAL TEST MATERIAL\n-----END PRIVATE KEY-----"
OBJECT_SCHEMA = {
    "type": "object",
    "properties": {"count": {"type": "integer", "minimum": 1}},
    "required": ["count"],
    "additionalProperties": False,
}


def token() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


# --- What the VS Code arm sends and accepts ----------------------------------------------


def vscode_request(text: str, **options: Any) -> dict[str, Any]:
    """extension.ts: defaultPolicy or choosePolicy's options, then ``text`` last;
    JSON.stringify drops the optional keys when they are undefined."""
    packet: dict[str, Any] = {
        "stage": "input",
        "profile": "privacy",
        "formattedPhones": False,
        "connectionStrings": False,
        "stripeKeys": False,
        "literals": [],
    }
    for key in ("stage", "profile", "formattedPhones", "connectionStrings", "stripeKeys"):
        packet[key] = options.pop(key, packet[key])
    packet["literals"] = options.pop("literals", [])
    for key in ("schema", "toolName", "allowedToolName"):
        if key in options:
            packet[key] = options.pop(key)
    assert not options, options
    packet["text"] = text
    return packet


def stringify(value: Any) -> bytes:
    """JSON.stringify for these packets: compact, non-ASCII kept, key order kept."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def utf16(text: str) -> list[int]:
    data = text.encode("utf-16-le", "surrogatepass")
    return [int.from_bytes(data[index : index + 2], "little") for index in range(0, len(data), 2)]


TEXT_CODES = {"pii_email", "pii_phone", "pii_ssn"}
BLOCK_CODES = {
    "secret_github_classic",
    "secret_github_fine_grained",
    "secret_aws_access_key_id",
    "secret_private_key",
    "secret_postgresql_uri",
    "secret_mongodb_uri",
    "secret_stripe_secret_test",
    "secret_stripe_secret_live",
    "secret_stripe_restricted_test",
    "secret_stripe_restricted_live",
    "literal_match",
    "json_invalid",
    "json_duplicate_key",
    "json_non_finite",
    "json_too_deep",
    "json_object_required",
    "json_schema_mismatch",
    "json_schema_work_limit",
    "tool_not_allowed",
    "runtime_error",
}
ERROR_CODES = BLOCK_CODES | {
    "invalid_policy",
    "output_limit_exceeded",
    "text_limit_exceeded",
    "finding_limit_exceeded",
    "connection_string_limit_exceeded",
    "connection_string_configuration_error",
    "stripe_key_limit_exceeded",
    "scanner_error",
}


def matches_redaction(text: str, source: str, findings: list[dict[str, int]]) -> bool:
    """runtime.ts matchesRedaction, on UTF-16 code units."""
    units, parts, offset = utf16(source), [], 0
    for item in sorted(findings, key=lambda finding: finding["start"]):
        if item["start"] < offset:
            offset = max(offset, item["end"])
            continue
        parts += units[offset : item["start"]] + utf16("[PII]")
        offset = item["end"]
    return utf16(text) == parts + units[offset:]


def vscode_accepts(record: bytes, request: dict[str, Any]) -> dict[str, Any]:
    """policy.ts parseResult: raises AssertionError where the arm reports invalid-response."""
    line = record.decode("utf-8", errors="strict")
    packet = json.loads(line)
    assert (json.dumps(packet, ensure_ascii=False, separators=(",", ":")) + "\n") == line
    base = ["version", "sdkVersion", "action", "findings"]
    assert sorted(packet) in (sorted(base), sorted([*base, "text"]))
    assert packet["version"] == 1 and isinstance(packet["sdkVersion"], str)
    findings, source = packet["findings"], utf16(request["text"])
    assert isinstance(findings, list) and len(findings) <= 256
    for item in findings:
        assert sorted(item) == ["code", "end", "start"]
        assert re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item["code"])
        start, end = item["start"], item["end"]
        assert type(start) is int and type(end) is int and start >= 0 and end <= len(source)
        assert (start == 0 and end == 0) or end > start
        for index in (start, end):
            assert index == len(source) or not 0xDC00 <= source[index] <= 0xDFFF
    # The arm pins its SDK version; parity means it pins this one.
    assert packet["sdkVersion"] == guardtrellis.__version__
    action, text = packet["action"], packet.get("text")
    if action in ("block", "error"):
        allowed = BLOCK_CODES if action == "block" else ERROR_CODES
        assert "text" not in packet and findings
        assert all(item["code"] in allowed for item in findings)
    elif action == "allow":
        assert findings == [] and text == request["text"]
    elif action == "warn":
        assert request["profile"] == "audit" and findings and text == request["text"]
        assert all(item["code"] == "invisible_control" for item in findings)
    elif action == "redact":
        assert request["profile"] == "privacy" and findings and text != request["text"]
        assert all(item["code"] in TEXT_CODES for item in findings)
        assert matches_redaction(text, request["text"], findings)
    else:
        raise AssertionError(action)
    return packet


def expected(action: str, findings=(), text: str | None = None) -> bytes:
    body: dict[str, Any] = {
        "version": 1,
        "sdkVersion": guardtrellis.__version__,
        "action": action,
        "findings": [{"code": code, "start": start, "end": end} for code, start, end in findings],
    }
    if text is not None:
        body["text"] = text
    return stringify(body) + b"\n"


def schema_validator(name: str) -> Draft202012Validator:
    if not SCHEMA_PATH.is_file():
        if os.environ.get("GT_REQUIRE_SPEC"):
            raise RuntimeError("GT_REQUIRE_SPEC is set but the protocol schema is missing")
        pytest.skip("Needs the platform repository checkout")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return Draft202012Validator({**schema["$defs"][name], "$defs": schema["$defs"]})


# --- Parity cases ------------------------------------------------------------------------


def parity_cases() -> list[tuple[str, dict[str, Any], bytes]]:
    secret = token()
    draft = f"{BOM}Fictional draft\r\n{JAPANESE} {GRIN}\n"
    contact = f"{GRIN} dev@example.org +12025550123 123-45-6789"
    phone = "Call +1 (202) 555-0123 for the fictional schedule."
    uri = "postgresql://fixture:fictional@db.example.org/example"
    mongo = "mongodb://fixture:fictional@db.example.org/example"
    stripe = "sk_test_" + "A" * 16
    phrase = "Fictional team phrase: Project Blue. Email dev@example.org."
    tool = {
        "profile": "tool",
        "stage": "tool",
        "toolName": "fictional_lookup",
        "allowedToolName": "fictional_lookup",
        "schema": OBJECT_SCHEMA,
    }
    cases = []
    for stage in ("input", "output", "retrieval", "tool"):
        cases += [
            (
                f"round trip {stage}",
                vscode_request(draft, stage=stage),
                expected("allow", (), draft),
            ),
            (
                f"redact {stage}",
                vscode_request("dev@example.org", stage=stage),
                expected("redact", [("pii_email", 0, 15)], "[PII]"),
            ),
        ]
    cases += [
        (
            "UTF-16 ranges after an emoji",
            vscode_request(contact),
            expected(
                "redact",
                [("pii_email", 3, 18), ("pii_phone", 19, 31), ("pii_ssn", 32, 43)],
                f"{GRIN} [PII] [PII] [PII]",
            ),
        ),
        ("contiguous phones only", vscode_request(phone), expected("allow", (), phone)),
        (
            "formatted phones opt-in",
            vscode_request(phone, formattedPhones=True),
            expected("redact", [("pii_phone", 5, 22)], "Call [PII] for the fictional schedule."),
        ),
        (
            "secrets block before masking",
            vscode_request(f"dev@example.org\n{KEY}"),
            expected("block", [("secret_private_key", 16, 16 + len(KEY))]),
        ),
        (
            "secret after non-BMP text",
            vscode_request(f"{GRIN}{SCRIPT_X} {secret}", profile="secrets"),
            expected("block", [("secret_github_classic", 5, 45)]),
        ),
        ("URI off", vscode_request(uri, profile="secrets"), expected("allow", (), uri)),
        (
            "URI on",
            vscode_request(uri, profile="secrets", connectionStrings=True),
            expected("block", [("secret_postgresql_uri", 0, len(uri))]),
        ),
        (
            "Mongo URI on",
            vscode_request(mongo, profile="secrets", connectionStrings=True),
            expected("block", [("secret_mongodb_uri", 0, len(mongo))]),
        ),
        ("Stripe off", vscode_request(stripe, profile="secrets"), expected("allow", (), stripe)),
        (
            "Stripe on",
            vscode_request(stripe, profile="secrets", stripeKeys=True),
            expected("block", [("secret_stripe_secret_test", 0, len(stripe))]),
        ),
        (
            "literal case differs",
            vscode_request(phrase, profile="secrets", literals=["project blue"]),
            expected("allow", (), phrase),
        ),
        (
            "literal matches",
            vscode_request(phrase, profile="secrets", literals=["Project Blue"]),
            expected("block", [("literal_match", 23, 35)]),
        ),
        (
            "audit warns with UTF-16 offsets",
            vscode_request(f"{GRIN}{ZWSP}fictional\n", profile="audit"),
            expected("warn", [("invisible_control", 2, 3)], f"{GRIN}{ZWSP}fictional\n"),
        ),
        (
            "audit between astral characters",
            vscode_request(f"{SCRIPT_X}{GRIN}{ZWSP}{SCRIPT_Y}{ZWSP} x", profile="audit"),
            expected(
                "warn",
                [("invisible_control", 4, 5), ("invisible_control", 7, 8)],
                f"{SCRIPT_X}{GRIN}{ZWSP}{SCRIPT_Y}{ZWSP} x",
            ),
        ),
        (
            "audit still blocks secrets",
            vscode_request(KEY, profile="audit"),
            expected("block", [("secret_private_key", 0, len(KEY))]),
        ),
        (
            "valid JSON",
            vscode_request('{"count": 2}\n', profile="json", schema=OBJECT_SCHEMA),
            expected("allow", (), '{"count": 2}\n'),
        ),
        (
            "JSON without schema",
            vscode_request("true", profile="json"),
            expected("allow", (), "true"),
        ),
    ]
    for text, code in (
        ('{"count":', "json_invalid"),
        ('{"count":1,"count":2}', "json_duplicate_key"),
        ('{"count":"fictional invalid value"}', "json_schema_mismatch"),
        ('{"count":1e999}', "json_non_finite"),
    ):
        cases.append(
            (
                code,
                vscode_request(text, profile="json", schema=OBJECT_SCHEMA),
                expected("block", [(code, 0, 0)]),
            )
        )
    cases += [
        (
            "schema contents never echoed",
            vscode_request('"x"', profile="json", schema={"pattern": "PRIVATE_SCHEMA_VALUE"}),
            expected("error", [("invalid_policy", 0, 0)]),
        ),
        (
            "tool allowed",
            vscode_request('{ "count": 2 }\n', **tool),
            expected("allow", (), '{ "count": 2 }\n'),
        ),
        (
            "tool needs an object",
            vscode_request("[]", **tool),
            expected("block", [("json_object_required", 0, 0)]),
        ),
        (
            "tool name differs",
            vscode_request('{ "count": 2 }', **{**tool, "toolName": "Fictional_lookup"}),
            expected("block", [("tool_not_allowed", 0, 0)]),
        ),
        (
            "tool needs its settings",
            vscode_request('{ "count": 2 }\n', profile="tool"),
            expected("error", [("invalid_policy", 0, 0)]),
        ),
        (
            "finding budget (0.2.1 default)",
            vscode_request("dev@example.org " * 257),
            expected("error", [("finding_limit_exceeded", 0, 0)]),
        ),
        (
            "largest astral text",
            vscode_request(GRIN * 100_000, profile="secrets"),
            expected("allow", (), GRIN * 100_000),
        ),
        (
            "largest NUL text",
            vscode_request("\0" * 100_000, profile="secrets"),
            expected("allow", (), "\0" * 100_000),
        ),
    ]
    return cases


CASES = parity_cases()


@pytest.mark.parametrize("name,request_packet,response", CASES, ids=[case[0] for case in CASES])
def test_vscode_packets_get_the_runtimes_responses(name, request_packet, response):
    raw = stringify(request_packet)
    assert protocol.handle(raw) == response
    vscode_accepts(response, request_packet)
    schema_validator("request").validate(request_packet)
    schema_validator("response").validate(json.loads(response))
    assert protocol.parse_response(response).action == json.loads(response)["action"]


@pytest.mark.skipif(not BRIDGE, reason="Set GT_VSCODE_RUNTIME to runtime/policy.py to compare")
def test_byte_for_byte_parity_with_the_vscode_bridge():
    for name, request_packet, _ in CASES:
        raw = stringify(request_packet)
        bridge = subprocess.run(
            [sys.executable, "-I", str(BRIDGE)], input=raw, capture_output=True, timeout=60
        )
        assert bridge.returncode == 0 and not bridge.stderr, name
        assert bridge.stdout == protocol.handle(raw), name


MALFORMED = [
    b"\xff",
    b"[]",
    b'{"text":"x","text":"y"}',
    b" " * 3_000_001,
    json.dumps(vscode_request("\ud800")).encode(),
    stringify(vscode_request("x", stage="unsupported")),
    stringify(vscode_request("x", profile="agent-default")),
    stringify(vscode_request("x", formattedPhones=1)),
    stringify(vscode_request("x", literals=["x"] * 129)),
    stringify(vscode_request("x", literals=[""])),
    stringify(vscode_request("x", schema=None)),
    stringify(vscode_request("x", toolName="")),
    stringify({"text": "x", "stage": "input"}),
    b'{"text":"x","stage":"input","profile":"privacy","formattedPhones":false,'
    b'"connectionStrings":false,"stripeKeys":false,"literals":[],"n":NaN}',
    b"[" * 100_000 + b"]" * 100_000,
]


@pytest.mark.parametrize("raw", MALFORMED, ids=range(len(MALFORMED)))
def test_malformed_requests_get_no_response(raw):
    with pytest.raises(protocol.ProtocolError):
        protocol.handle(raw)
    stdout = io.BytesIO()
    assert protocol.serve(io.BytesIO(raw), stdout) == 2 and stdout.getvalue() == b""


# --- Deliberate differences from the 0.2.1 bridge ----------------------------------------


@pytest.mark.parametrize(
    "text",
    ["x" * 100_001, GRIN * 100_001, "\u00e9" * 100_000 + "x" * 100],
    ids=["ascii", "astral", "two-byte"],
)
def test_text_past_the_limit_is_an_error_answer_that_never_echoes_the_text(text):
    # The VS Code arm sends whole documents and shows the answer: past the limit it gets
    # text_limit_exceeded (class scan_error), not a silent exit.
    raw = stringify(vscode_request(text, profile="secrets"))
    stdout = io.BytesIO()
    assert protocol.serve(io.BytesIO(raw), stdout) == 0
    response = json.loads(stdout.getvalue())
    assert response["action"] == "error"
    assert response["findings"] == [{"code": "text_limit_exceeded", "start": 0, "end": 0}]
    assert "text" not in response and text[:20].encode() not in stdout.getvalue()


def test_text_past_the_limit_with_another_problem_is_still_malformed():
    raw = stringify(vscode_request("x" * 100_001, stage="unsupported"))
    with pytest.raises(protocol.ProtocolError):
        protocol.handle(raw)


def test_an_unknown_request_key_is_an_error_that_names_it_and_never_the_text():
    # A newer arm's safety option must not be dropped silently (the schema sets
    # additionalProperties false on the request).
    packet = {
        **vscode_request("acme", profile="secrets", literals=["ACME"]),
        "literalsCaseInsensitive": True,
    }
    response = protocol.handle(stringify(packet))
    assert response == expected("error", [("unknown_request_key_literals_case_insensitive", 0, 0)])
    assert b"acme" not in response.lower().replace(b"unknown_request_key", b"")
    schema_validator("response").validate(json.loads(response))
    stdout = io.BytesIO()
    assert protocol.serve(io.BytesIO(stringify(packet)), stdout) == 0
    assert stdout.getvalue() == response


def test_unknown_keys_that_cannot_be_named_safely_are_reported_generically():
    text = "my secret draft"
    packet = {**vscode_request(text), text: 1, "zFuture": {}, "x" * 50: 2, "b-c": 3}
    body = json.loads(protocol.handle(stringify(packet)))
    assert body["action"] == "error" and "text" not in body
    assert [item["code"] for item in body["findings"]] == [
        "unknown_request_key",
        "unknown_request_key_z_future",
    ]
    assert text not in json.dumps(body)


def test_a_malformed_request_with_unknown_keys_still_gets_no_response():
    packet = {**vscode_request("x", stage="unsupported"), "futureOption": 1}
    with pytest.raises(protocol.ProtocolError):
        protocol.handle(stringify(packet))


def fake_result(monkeypatch, *findings: Finding, action: Action = Action.BLOCK) -> None:
    result = Result(action, Stage.INPUT, None, findings)
    monkeypatch.setattr(protocol, "_scan", lambda request: result)


def test_new_finding_codes_pass_through_and_malformed_ones_do_not(monkeypatch):
    fake_result(
        monkeypatch,
        Finding("secret_new_vendor_2027", 2, 4),
        Finding("Custom_Code", 0, 1),
    )
    response = protocol.handle(stringify(vscode_request(f"{GRIN}abc", profile="secrets")))
    assert response == expected(
        "block", [("secret_new_vendor_2027", 3, 5), ("runtime_error", 0, 2)]
    )
    schema_validator("response").validate(json.loads(response))
    parsed = protocol.parse_response(response)
    assert [item.code for item in parsed.findings] == ["secret_new_vendor_2027", "runtime_error"]


def test_findings_after_a_redaction_have_no_position(monkeypatch):
    fake_result(monkeypatch, Finding("secret_x", 0, 3, revision=1))
    response = protocol.handle(stringify(vscode_request("abcdef", profile="secrets")))
    assert response == expected("block", [("secret_x", 0, 0)])


def test_capped_findings_fit_the_schema_with_a_marker():
    packet = vscode_request(" ".join(f"user{index}@example.org" for index in range(300)))
    with capped_findings():
        response = protocol.handle(stringify(packet))
    body = json.loads(response)
    schema_validator("response").validate(body)
    assert body["action"] == "block" and "text" not in body
    assert len(body["findings"]) == MAX_FINDINGS
    assert body["findings"][-1] == {"code": "over_cap", "start": 0, "end": 0}
    assert {item["code"] for item in body["findings"][:-1]} == {"pii_email"}
    # The 0.2.1 arm rejects this (PII codes in a block); Wave 2's arm must accept over_cap.


def test_responses_past_the_byte_limit_become_an_error(monkeypatch):
    monkeypatch.setattr(protocol, "MAX_RESPONSE_BYTES", 100)
    response = protocol.handle(stringify(vscode_request("a" * 200, profile="secrets")))
    assert response == expected("error", [("output_limit_exceeded", 0, 0)])


def test_unexpected_failures_are_runtime_errors(monkeypatch):
    def broken(request):
        raise RuntimeError("bug")

    monkeypatch.setattr(protocol, "_scan", broken)
    response = protocol.handle(stringify(vscode_request("text")))
    assert response == expected("error", [("runtime_error", 0, 0)])


def test_serve_writes_one_line_and_reports_write_failures():
    raw = stringify(vscode_request("dev@example.org"))
    stdout = io.BytesIO()
    assert protocol.serve(io.BytesIO(raw), stdout) == 0
    assert stdout.getvalue() == expected("redact", [("pii_email", 0, 15)], "[PII]")

    class Closed(io.BytesIO):
        def write(self, data):  # type: ignore[override]
            raise OSError("closed")

    assert protocol.serve(io.BytesIO(raw), Closed()) == 3


# --- The client side ---------------------------------------------------------------------


def test_parse_response_tolerates_unknown_keys_and_codes():
    raw = json.dumps(
        {
            "version": 1,
            "sdkVersion": "0.4.0",
            "action": "warn",
            "findings": [{"code": "pii_from_2028", "start": 1, "end": 2, "hint": "x"}],
            "text": "abc",
            "classes": {"pii": 1},
        }
    )
    parsed = protocol.parse_response(raw)
    assert parsed.action == "warn" and parsed.text == "abc"
    assert parsed.findings == (protocol.ResponseFinding("pii_from_2028", 1, 2),)


@pytest.mark.parametrize(
    "body",
    [
        {"version": 2, "sdkVersion": "1.0.0", "action": "allow", "findings": [], "text": ""},
        {"version": 1, "sdkVersion": "1.0.0", "action": "quarantine", "findings": []},
        {"version": 1, "sdkVersion": "1.0.0", "action": "block", "findings": [], "text": "x"},
        {"version": 1, "sdkVersion": "1.0.0", "action": "allow", "findings": []},
        {"version": 1, "sdkVersion": 1, "action": "error", "findings": []},
        {"version": 1, "sdkVersion": "1.0.0", "action": "block", "findings": [{"code": "x"}]},
        {
            "version": 1,
            "sdkVersion": "1.0.0",
            "action": "block",
            "findings": [{"code": "Bad", "start": 0, "end": 0}],
        },
        {
            "version": 1,
            "sdkVersion": "1.0.0",
            "action": "block",
            "findings": [{"code": "x", "start": 3, "end": 2}],
        },
        {
            "version": 1,
            "sdkVersion": "1.0.0",
            "action": "block",
            "findings": [{"code": "x", "start": 0, "end": 0}] * 257,
        },
    ],
)
def test_parse_response_rejects_what_it_cannot_act_on(body):
    with pytest.raises(protocol.ProtocolError):
        protocol.parse_response(json.dumps(body))


def test_protocol_objects_and_errors_never_print_the_text():
    secret = token()
    request = protocol.parse_request(stringify(vscode_request(f"draft {secret}", literals=["x"])))
    response = protocol.parse_response(expected("allow", (), f"draft {secret}"))
    shown = [repr(request), str(request), repr(response), str(response)]
    for raw in (
        stringify({**vscode_request(secret), "zFuture": 1}),
        stringify(vscode_request(secret, stage="unsupported")),
        b'{"text":"' + secret.encode() + b'"',
    ):
        with pytest.raises(protocol.ProtocolError) as error:
            protocol.parse_request(raw)
        shown += [str(error.value), repr(error.value)]
    assert not [item for item in shown if secret in item]


def test_unknown_key_codes_always_fit_the_schema():
    keys = ["aBcDeFgHiJ" * 4, "a" * 40, "aB" * 20, "literalsCaseInsensitive", "x"]
    body = json.loads(
        protocol.handle(stringify({**vscode_request("draft"), **dict.fromkeys(keys, 1)}))
    )
    codes = [item["code"] for item in body["findings"]]
    assert all(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) for code in codes), codes
    assert "unknown_request_key" in codes and "unknown_request_key_x" in codes
    assert "unknown_request_key_literals_case_insensitive" in codes
    schema_validator("response").validate(body)
    assert protocol.parse_response(stringify(body) + b"\n").action == "error"
