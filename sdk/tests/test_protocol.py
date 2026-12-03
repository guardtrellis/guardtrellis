"""Editor protocol v1: the wire format, and the engine behind it.

A request is decided by the same engine and decision path as the hooks (``engine.decide``),
with the engine's scan budget, not by the 0.2.1 scanner the VS Code arm's Python bridge
ran. A draft (stage ``input``) is judged like ``tool_output``, so it is masked before it
leaves the editor; anything else, and every automatic check, is a ``file_read_content``.
Profiles name decision-table policies (``json`` and ``tool`` are ``secrets`` plus their
validation). Packets are shaped as the VS Code arm builds them (``{ ...options, text }``
through ``JSON.stringify``); non-BMP characters exercise the UTF-16 offsets.
"""

from __future__ import annotations

import io
import json
import os
import random
import re
import string
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

import guardtrellis
from guardtrellis import Finding, protocol
from guardtrellis.guard import MAX_FINDINGS

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "docs" / "spec" / "protocol-v1.schema.json"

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
    for key in ("schema", "toolName", "allowedToolName", "automatic"):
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


# --- What the engine decides for editor requests --------------------------------------


def engine_cases() -> list[tuple[str, dict[str, Any], bytes]]:
    secret = token()
    draft = f"{BOM}Fictional draft\r\n{JAPANESE} {GRIN}\n"
    contact = f"{GRIN} dev@example.org +12025550123 123-45-6789"
    phone = "Call +1 (202) 555-0123 for the fictional schedule."
    uri = "postgresql://fixture:fictional@db.example.org/example"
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
        # One event kind for every stage: the stage no longer changes the decision.
        cases += [
            (
                f"round trip {stage}",
                vscode_request(draft, stage=stage, profile="secrets"),
                expected("allow", (), draft),
            ),
            (
                # In a draft the invisible character is removed; elsewhere it is a warning.
                f"a byte order mark under privacy, {stage}",
                vscode_request(draft, stage=stage),
                expected("redact", [("invisible_control", 0, 1)], draft[1:])
                if stage == "input"
                else expected("warn", [("invisible_control", 0, 1)], draft),
            ),
            (
                # A draft is judged like tool output: masked before it leaves the editor. A
                # file's content with personal details is blocked.
                f"personal details under privacy, {stage}",
                vscode_request("dev@example.org", stage=stage),
                expected("redact", [("pii_email", 0, 15)], "[PII]")
                if stage == "input"
                else expected("block", [("pii_email", 0, 15)]),
            ),
            (
                f"an automatic check is a file read, {stage}",
                vscode_request("dev@example.org", stage=stage, automatic=True),
                expected("block", [("pii_email", 0, 15)]),
            ),
        ]
    cases += [
        (
            "UTF-16 ranges after an emoji",
            vscode_request(contact, stage="retrieval"),
            expected("block", [("pii_email", 3, 18), ("pii_phone", 19, 31), ("pii_ssn", 32, 43)]),
        ),
        (
            "personal details pass under secrets",
            vscode_request(contact, profile="secrets"),
            expected("allow", (), contact),
        ),
        ("contiguous phones only", vscode_request(phone), expected("allow", (), phone)),
        (
            "formatted phones opt-in",
            vscode_request(phone, stage="retrieval", formattedPhones=True),
            expected("block", [("pii_phone", 5, 22)]),
        ),
        (
            "a key and an address in a draft are masked",
            vscode_request(f"dev@example.org\n{KEY}"),
            expected(
                "redact",
                [("pii_email", 0, 15), ("secret_private_key", 16, 16 + len(KEY))],
                "[PII]\n[SECRET]",
            ),
        ),
        (
            "a key and an address in retrieved text are blocked",
            vscode_request(f"dev@example.org\n{KEY}", stage="retrieval"),
            expected("block", [("pii_email", 0, 15), ("secret_private_key", 16, 16 + len(KEY))]),
        ),
        (
            "secret after non-BMP text",
            vscode_request(f"{GRIN}{SCRIPT_X} {secret}", profile="secrets", stage="output"),
            expected("block", [("secret_github_classic", 5, 45)]),
        ),
        # The engine always runs the URI and Stripe detectors, as for the hooks: the
        # request's flags can no longer turn them off.
        (
            "URI flag off",
            vscode_request(uri, profile="secrets", stage="retrieval"),
            expected("block", [("secret_postgresql_uri", 0, len(uri))]),
        ),
        (
            "Stripe flag off",
            vscode_request(stripe, profile="secrets", stage="retrieval"),
            expected("block", [("secret_stripe_secret_test", 0, len(stripe))]),
        ),
        (
            "literal case differs",
            vscode_request(phrase, profile="secrets", literals=["project blue"]),
            expected("allow", (), phrase),
        ),
        (
            "literal matches",
            vscode_request(phrase, profile="secrets", stage="retrieval", literals=["Project Blue"]),
            expected("block", [("literal_match", 23, 35)]),
        ),
        (
            "a literal in a draft is masked",
            vscode_request(phrase, profile="secrets", literals=["Project Blue"]),
            expected(
                "redact",
                [("literal_match", 23, 35)],
                "Fictional team phrase: [SECRET]. Email dev@example.org.",
            ),
        ),
        (
            "audit warns on invisible characters with UTF-16 offsets",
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
            # The audit policy only reports: the text comes back, with the finding.
            "audit warns on secrets and keeps the text",
            vscode_request(KEY, profile="audit"),
            expected("warn", [("secret_private_key", 0, len(KEY))], KEY),
        ),
        (
            "a secret glued by a zero-width space is still found",
            vscode_request(f"{secret[:10]}{ZWSP}{secret[10:]}", profile="secrets", stage="output"),
            expected("block", [("secret_github_classic", 0, 41)]),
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
        (
            "a secret inside valid JSON",
            vscode_request(
                json.dumps({"count": 2, "note": secret}), profile="json", stage="output"
            ),
            expected("block", [("secret_github_classic", 22, 62)]),
        ),
        (
            "a secret inside invalid JSON: both",
            vscode_request(f'{{"note": "{secret}"', profile="json"),
            expected("block", [("json_invalid", 0, 0), ("secret_github_classic", 10, 50)]),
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
            "past the 0.2.1 text limit",
            vscode_request("fictional line\n" * 10_000, profile="secrets"),
            expected("allow", (), "fictional line\n" * 10_000),
        ),
        (
            "largest astral text",
            vscode_request(GRIN * 100_000, profile="secrets"),
            expected("allow", (), GRIN * 100_000),
        ),
        (
            "NUL characters under secrets",
            vscode_request("\0" * 100_000, profile="secrets"),
            expected("allow", (), "\0" * 100_000),
        ),
    ]
    return cases


CASES = engine_cases()


@pytest.mark.parametrize("name,request_packet,response", CASES, ids=[case[0] for case in CASES])
def test_editor_requests_get_the_engines_decisions(name, request_packet, response):
    raw = stringify(request_packet)
    assert protocol.handle(raw) == response, name
    schema_validator("request").validate(request_packet)
    schema_validator("response").validate(json.loads(response))
    protocol.parse_response(response)


def test_the_protocol_decides_as_the_engine_does_for_a_file_read():
    from guardtrellis import engine

    text = f"key {token()} and dev@example.org"
    profiles = (("secrets", "secrets"), ("privacy", "privacy"), ("audit", "audit"))
    stages = (
        ("input", "tool_output"),
        ("output", "file_read_content"),
        ("tool", "file_read_content"),
    )
    for (profile, policy), (stage, kind) in ((p, s) for p in profiles for s in stages):
        decision = engine.decide(text, policy=policy, kind=kind, origin="editor")
        packet = vscode_request(text, profile=profile, stage=stage)
        body = json.loads(protocol.handle(stringify(packet)))
        assert body["action"] == decision.action.value, (profile, stage)
        assert [item["code"] for item in body["findings"]] == [f.code for f in decision.findings]
        assert body.get("text") == decision.text


def test_past_the_engines_budget_the_rest_is_a_scan_error_never_allowed():
    from guardtrellis import engine

    text = "fictional text\n" * (engine.MAX_SCAN_CHARS // 15 + 100)
    assert len(text) > engine.MAX_SCAN_CHARS
    for profile in ("secrets", "privacy"):
        body = json.loads(protocol.handle(stringify(vscode_request(text, profile=profile))))
        assert body["action"] == "block" and "text" not in body, profile
        assert "scan_budget_exceeded" in [item["code"] for item in body["findings"]]
        schema_validator("response").validate(body)
    # The audit policy never blocks; it reports that the rest was not scanned.
    body = json.loads(protocol.handle(stringify(vscode_request(text, profile="audit"))))
    assert body["action"] == "warn" and "scan_budget_exceeded" in str(body["findings"])


def test_a_large_document_within_the_budget_comes_back_whole():
    text = (f"{GRIN} fictional line\n") * 40_000  # 720,000 characters
    body = json.loads(protocol.handle(stringify(vscode_request(text, profile="secrets"))))
    assert body == {
        "version": 1,
        "sdkVersion": guardtrellis.__version__,
        "action": "allow",
        "findings": [],
        "text": text,
    }


def test_the_effective_config_applies_as_for_a_hook(tmp_path):
    """A config that cannot be used fails closed (every action block), here as for a hook:
    an invisible character that warns under privacy is blocked."""
    from guardtrellis.config import load_effective

    user = tmp_path / "user"
    user.mkdir()
    (user / "config.toml").write_text("this is [not toml", encoding="utf-8")
    asked: list[str] = []

    def load_config(policy):
        asked.append(policy)
        return load_effective(None, policy=policy, managed_file=tmp_path / "none", user_dir=user)

    raw = stringify(vscode_request(f"fictional{ZWSP}draft", profile="privacy", stage="output"))
    assert protocol.handle(raw) == expected(
        "warn", [("invisible_control", 9, 10)], f"fictional{ZWSP}draft"
    )
    assert protocol.handle(raw, load_config=load_config) == expected(
        "block", [("invisible_control", 9, 10)]
    )
    audit = stringify(vscode_request("fictional draft", profile="audit"))
    assert protocol.handle(audit, load_config=load_config) == expected(
        "allow", (), "fictional draft"
    )
    assert asked == ["privacy", "audit"]


def test_automatic_checks_never_honour_inline_suppressions(tmp_path):
    """Review 2, N9: an automatic check is not a scan a person asked for, so a marker an
    agent or a dependency planted next to a finding cannot hide it from the Problems panel.
    A check a person runs honours the user's inline suppressions."""
    from guardtrellis.config import load_effective

    user = tmp_path / "user"
    user.mkdir()
    (user / "config.toml").write_text(
        "schema_version = 1\n[suppressions]\ninline = true\n", encoding="utf-8"
    )

    def load_config(policy):
        return load_effective(None, policy=policy, managed_file=tmp_path / "none", user_dir=user)

    text = "mail dev@example.org  # guardtrellis: ignore[pii_email]"
    asked = stringify(vscode_request(text, stage="retrieval"))
    assert protocol.handle(asked, load_config=load_config) == expected("allow", (), text)
    automatic = stringify(vscode_request(text, stage="retrieval", automatic=True))
    assert protocol.handle(automatic, load_config=load_config) == expected(
        "block", [("pii_email", 5, 20)]
    )


@pytest.mark.parametrize(
    "policy, action, codes, masked",
    [
        # Every blocking policy masks the secret in a draft; privacy the address too.
        ("agent-default", "redact", ["secret_github_classic"], "key [SECRET], mail {email}"),
        ("secrets", "redact", ["secret_github_classic"], "key [SECRET], mail {email}"),
        ("privacy", "redact", ["secret_github_classic", "pii_email"], "key [SECRET], mail [PII]"),
        # Audit only reports: the draft comes back as it was.
        ("audit", "warn", ["secret_github_classic", "pii_email"], "key {secret}, mail {email}"),
    ],
)
def test_a_draft_is_masked_like_tool_output_under_each_policy(
    monkeypatch, policy, action, codes, masked
):
    """A draft (stage input) is judged like tool output: the engine's masked text is what
    comes back, so the secret never leaves the editor (integrator decision, review 2)."""
    secret, email = token(), "dev@example.org"
    text = f"key {secret}, mail {email}"
    profile = {"agent-default": "secrets", "secrets": "secrets", "privacy": "privacy"}.get(
        policy, "audit"
    )
    if policy == "agent-default":
        # No profile names agent-default; the hooks' default policy stands in for secrets.
        monkeypatch.setitem(protocol.POLICY_BY_PROFILE, "secrets", "agent-default")
    body = json.loads(protocol.handle(stringify(vscode_request(text, profile=profile))))
    assert body["action"] == action
    assert [item["code"] for item in body["findings"]] == codes
    assert body["text"] == masked.format(secret=secret, email=email)
    if action == "redact":
        assert secret not in json.dumps(body)
    schema_validator("response").validate(body)
    # The same text read as a file's content is blocked, never masked (except under audit).
    content = json.loads(
        protocol.handle(stringify(vscode_request(text, profile=profile, stage="retrieval")))
    )
    assert content["action"] == ("warn" if policy == "audit" else "block")


def test_a_config_that_cannot_be_loaded_is_a_runtime_error():
    def load_config(policy):
        raise OSError("unreadable")

    raw = stringify(vscode_request("fictional draft", profile="secrets"))
    assert protocol.handle(raw, load_config=load_config) == expected(
        "error", [("runtime_error", 0, 0)]
    )


def test_more_than_the_response_holds_keeps_every_scan_error_code(monkeypatch):
    findings = [Finding("pii_email", index, index + 1) for index in range(300)]
    fake_result(monkeypatch, *findings, Finding("scan_budget_exceeded", 300, 400))
    body = json.loads(protocol.handle(stringify(vscode_request("x" * 400, profile="secrets"))))
    codes = [item["code"] for item in body["findings"]]
    assert len(codes) == MAX_FINDINGS and codes[-1] == "over_cap"
    assert codes[-2] == "scan_budget_exceeded" and codes.count("pii_email") == MAX_FINDINGS - 2
    schema_validator("response").validate(body)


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
    stringify(vscode_request("x", automatic=1)),
    stringify(vscode_request("x", automatic=None)),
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


# --- Beyond the schema's shape ----------------------------------------------------------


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


def fake_result(monkeypatch, *findings: Finding, action: str = "block") -> None:
    outcome = protocol.Outcome(action, findings)
    monkeypatch.setattr(protocol, "_scan", lambda request, load_config=None: outcome)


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
    packet = vscode_request(
        " ".join(f"user{index}@example.org" for index in range(300)), stage="retrieval"
    )
    response = protocol.handle(stringify(packet))
    body = json.loads(response)
    schema_validator("response").validate(body)
    assert body["action"] == "block" and "text" not in body
    assert len(body["findings"]) == MAX_FINDINGS
    assert body["findings"][-1] == {"code": "over_cap", "start": 0, "end": 0}
    assert {item["code"] for item in body["findings"][:-1]} == {"pii_email"}


def test_responses_past_the_byte_limit_become_an_error(monkeypatch):
    monkeypatch.setattr(protocol, "MAX_RESPONSE_BYTES", 100)
    response = protocol.handle(stringify(vscode_request("a" * 200, profile="secrets")))
    assert response == expected("error", [("output_limit_exceeded", 0, 0)])


def test_unexpected_failures_are_runtime_errors(monkeypatch):
    def broken(request, load_config=None):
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
