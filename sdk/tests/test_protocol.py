"""Editor protocol v1: the wire format, and the engine behind it.

A request is decided by the same engine and decision path as the hooks (``engine.decide``),
within the v1 text limits (100,000 characters, 400,000 UTF-8 bytes), not by the 0.2.1
scanner the VS Code arm's Python bridge ran. A draft (stage ``input``) is judged like
``tool_output``, so it is masked before it leaves the editor; anything else, and every
automatic check, is a ``file_read_content``. Profiles name decision-table policies
(``json`` and ``tool`` are ``secrets`` plus their validation). Packets are shaped as the
VS Code arm builds them (``{ ...options, text }`` through ``JSON.stringify``); non-BMP
characters exercise the UTF-16 offsets.
"""

from __future__ import annotations

import base64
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

from guardtrellis import Finding, __version__, protocol
from guardtrellis._semver import to_semver
from guardtrellis.guard import MAX_FINDINGS, capped_findings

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
        "sdkVersion": to_semver(__version__),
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
            "the longest text",
            vscode_request("x" * 100_000, profile="secrets"),
            expected("allow", (), "x" * 100_000),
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


@pytest.mark.parametrize(
    "text",
    [
        "x" * 100_001,
        GRIN * 100_001,
        "\u00e9" * 100_000 + "x",
        "fictional line\n" * 70_000,  # past the engine's scan budget too
    ],
    ids=["ascii", "astral", "two-byte", "past-the-scan-budget"],
)
def test_text_past_either_v1_limit_is_an_error_that_never_echoes_it(text):
    """A13: 100,000 characters and 400,000 UTF-8 bytes; past either, error with
    text_limit_exceeded and no text, whatever the profile or stage."""
    secret = token()
    text = secret + text[len(secret) :]
    for options in ({}, {"profile": "audit"}, {"stage": "retrieval", "automatic": True}):
        raw = stringify(vscode_request(text, **options))
        stdout = io.BytesIO()
        assert protocol.serve(io.BytesIO(raw), stdout) == 0
        assert stdout.getvalue() == expected("error", [("text_limit_exceeded", 0, 0)]), options
        assert secret.encode() not in stdout.getvalue()
        schema_validator("response").validate(json.loads(stdout.getvalue()))
        assert protocol.parse_response(stdout.getvalue()).text is None


def test_the_byte_limit_holds_on_its_own(monkeypatch):
    # 100,000 code points are at most 400,000 bytes, so lift the character limit to see it.
    monkeypatch.setattr(protocol, "MAX_TEXT_CHARS", 200_000)
    assert protocol.handle(stringify(vscode_request(GRIN * 100_000, profile="secrets"))) == (
        expected("allow", (), GRIN * 100_000)
    )
    assert protocol.handle(stringify(vscode_request(GRIN * 100_000 + "x", profile="secrets"))) == (
        expected("error", [("text_limit_exceeded", 0, 0)])
    )


def test_text_past_the_limit_with_another_problem_is_still_malformed():
    with pytest.raises(protocol.ProtocolError):
        protocol.handle(stringify(vscode_request("x" * 100_001, stage="unsupported")))


def test_utf16_offsets_hold_up_to_the_limit():
    email = "dev@example.org"
    text = GRIN * (100_000 - len(email) - 1) + " " + email
    assert len(text) == 100_000
    start = 2 * (100_000 - len(email) - 1) + 1
    response = protocol.handle(stringify(vscode_request(text, stage="retrieval")))
    assert response == expected("block", [("pii_email", start, start + len(email))])
    assert utf16(text)[start : start + len(email)] == [ord(c) for c in email]


@pytest.mark.parametrize(
    "raw",
    [b" " * 3_000_001, b"{" * 5_000_000, b"PLANTED_TEXT " * 300_000],
    ids=["spaces", "unbalanced", "text"],
)
def test_an_oversized_packet_is_one_error_response_read_no_further(raw):
    """A13 / C03: the bounded reader answers packet_limit_exceeded, with no echoed input and
    no draft, and reads one byte past the limit at most."""
    stdin = io.BytesIO(raw)
    stdout = io.BytesIO()
    assert protocol.serve(stdin, stdout) == 0
    assert stdin.tell() == protocol.MAX_REQUEST_BYTES + 1
    assert stdout.getvalue() == expected("error", [("packet_limit_exceeded", 0, 0)])
    assert b"PLANTED" not in stdout.getvalue()
    schema_validator("response").validate(json.loads(stdout.getvalue()))


def emails(count: int) -> str:
    return " ".join(f"user{index}@example.org" for index in range(count))


PAST_THE_CAP = expected("error", [("finding_limit_exceeded", 0, 0)])


@pytest.mark.parametrize("count", [255, 256, 257])
@pytest.mark.parametrize(
    "options, within",
    [({}, "redact"), ({"profile": "audit"}, "warn"), ({"stage": "retrieval"}, "block")],
    ids=["draft", "audit", "content"],
)
@pytest.mark.parametrize("capped", [False, True], ids=["default", "capped-collector"])
def test_past_the_finding_cap_the_editor_hands_back_no_text(count, options, within, capped):
    """A12: within the cap, the decision as before; past it, the pinned v1 answer (0.2.1's
    runtime/policy.py): error with only finding_limit_exceeded, no position and no text. A
    caller that enabled guard's capped collector gets its capped list instead: error (block
    stays block) with the first 255 findings and the over_cap marker, and no text."""
    with capped_findings(capped):
        response = protocol.handle(stringify(vscode_request(emails(count), **options)))
    body = json.loads(response)
    codes = [item["code"] for item in body["findings"]]
    if count <= MAX_FINDINGS:
        assert body["action"] == within and codes == ["pii_email"] * count
        assert ("text" in body) == (within != "block")
    elif not capped:
        assert response == PAST_THE_CAP
    else:
        assert body["action"] == ("block" if within == "block" else "error")
        assert "text" not in body
        assert codes == ["pii_email"] * (MAX_FINDINGS - 1) + ["over_cap"]
    schema_validator("response").validate(body)
    assert protocol.parse_response(stringify(body) + b"\n").action == body["action"]


def decoys() -> str:
    """More base64 runs than the encoded pass decodes: it reports coverage_partial_encoded."""
    from guardtrellis import _secret_formats

    rng = random.Random(9)
    runs = (
        "note: "
        + base64.b64encode(
            (
                "release notes " + "".join(rng.choice(string.ascii_letters) for _ in range(12))
            ).encode()
        ).decode()
        for _ in range(_secret_formats.MAX_ENCODED_CANDIDATES + 5)
    )
    return "\n".join(runs)


@pytest.mark.parametrize("profile", ["secrets", "privacy", "audit"])
@pytest.mark.parametrize("stage", ["input", "retrieval"])
def test_an_incomplete_check_says_why_and_withholds_the_draft(profile, stage):
    """A09: partial coverage is a warning to the engine, but the editor never hands back a
    draft it could not check whole."""
    text = decoys()
    body = json.loads(
        protocol.handle(stringify(vscode_request(text, profile=profile, stage=stage)))
    )
    assert body["action"] == "error" and "text" not in body
    assert [item["code"] for item in body["findings"]] == ["coverage_partial_encoded"]
    schema_validator("response").validate(body)


# B16: every code that says a check did not cover the whole text, the schema's
# $defs.incompleteCode.examples. Sahil's second round named the six after the first three.
INCOMPLETE_CODES = (
    "over_cap",
    "finding_limit_exceeded",
    "coverage_partial_encoded",
    "mask_limit_exceeded",
    "deadline_exceeded",
    "internal_error",
    "text_limit_exceeded",
    "output_limit_exceeded",
    "packet_limit_exceeded",
    "connection_string_limit_exceeded",
    "stripe_key_limit_exceeded",
    "scan_budget_exceeded",
    "self_protection_budget_exceeded",
    "scanner_timeout",
    "callback_timeout",
    "json_schema_work_limit",
    "scanner_error",
    "callback_error",
    "connection_string_configuration_error",
    "runtime_error",
    "invalid_policy",
    "invalid_text_type",
    "event_too_large",
    "event_invalid_json",
    "event_too_deep",
    "event_bad_shape",
    "event_unknown",
    "unknown_request_key",
)


@pytest.mark.parametrize("action", ["allow", "warn", "redact"])
@pytest.mark.parametrize("code", INCOMPLETE_CODES)
def test_no_draft_beside_any_incomplete_check_code(monkeypatch, code, action):
    """B16: the producer answers error with the code and no text; the schema and the reader
    refuse a draft beside it."""
    outcome = protocol.Outcome(action, (Finding(code),), "draft")
    monkeypatch.setattr(protocol, "_scan", lambda request, load_config=None: outcome)
    said = "finding_limit_exceeded" if code == "over_cap" else code  # A12's pinned answer
    assert protocol.handle(stringify(vscode_request("draft"))) == expected("error", [(said, 0, 0)])
    drafted = {**HEADER, "action": action, "findings": [CODE(code)], "text": "draft"}
    assert not schema_validator("response").is_valid(drafted)
    with pytest.raises(protocol.ProtocolError, match="incomplete"):
        protocol.parse_response(json.dumps(drafted))


def test_a_code_shown_as_runtime_error_withholds_the_draft(monkeypatch):
    """The completeness check reads the codes as sent: a malformed one goes out as
    runtime_error, which says the check failed."""
    outcome = protocol.Outcome("warn", (Finding("Custom_Code", 0, 1),), "draft")
    monkeypatch.setattr(protocol, "_scan", lambda request, load_config=None: outcome)
    response = protocol.handle(stringify(vscode_request("draft")))
    assert response == expected("error", [("runtime_error", 0, 1)])


def test_an_injected_partial_warning_still_returns_no_draft(monkeypatch):
    """B16: the producer, not only the engine, refuses a draft beside an incomplete check."""
    outcome = protocol.Outcome("warn", (Finding("coverage_partial_encoded"),), "draft")
    monkeypatch.setattr(protocol, "_scan", lambda request, load_config=None: outcome)
    response = protocol.handle(stringify(vscode_request("draft")))
    assert response == expected("error", [("coverage_partial_encoded", 0, 0)])


@pytest.mark.parametrize(
    "action, extra",
    [
        ("redact", (Finding("coverage_partial_encoded"), Finding("over_cap"))),
        ("block", (Finding("scan_budget_exceeded", 300, 400), Finding("over_cap"))),
        ("warn", ()),
        ("allow", (Finding("finding_limit_exceeded"),)),
    ],
)
def test_past_the_cap_every_decision_is_the_pinned_answer(monkeypatch, action, extra):
    """A12: whatever the decision and whatever else the findings say, past 256 findings or
    beside a cap code, the pinned v1 error with finding_limit_exceeded alone."""
    count = 300 if extra else MAX_FINDINGS + 1
    findings = [Finding("pii_email", index, index + 1) for index in range(count)]
    outcome = protocol.Outcome(action, (*findings, *extra), "x" * 400)
    monkeypatch.setattr(protocol, "_scan", lambda request, load_config=None: outcome)
    assert protocol.handle(stringify(vscode_request("x" * 400))) == PAST_THE_CAP


@pytest.mark.parametrize(
    "reason", [Finding("coverage_partial_encoded"), Finding("scan_budget_exceeded", 300, 400)]
)
def test_the_capped_collector_keeps_every_reason_in_its_capped_list(monkeypatch, reason):
    """Under guard's capped collector the capped list keeps the first finding of every
    coverage_partial and scan_error code (A09), with no draft."""
    findings = [Finding("pii_email", index, index + 1) for index in range(300)]
    outcome = protocol.Outcome("redact", (*findings, reason, Finding("over_cap")), "x" * 400)
    monkeypatch.setattr(protocol, "_scan", lambda request, load_config=None: outcome)
    with capped_findings():
        body = json.loads(protocol.handle(stringify(vscode_request("x" * 400))))
    codes = [item["code"] for item in body["findings"]]
    assert body["action"] == "error" and "text" not in body
    assert len(codes) == MAX_FINDINGS and codes[-2:] == [reason.code, "over_cap"]
    schema_validator("response").validate(body)


def test_a_capped_warning_from_invisible_characters_hands_back_no_draft():
    with capped_findings():
        body = json.loads(protocol.handle(stringify(vscode_request(ZWSP * 257, profile="audit"))))
    assert body["action"] == "error" and "text" not in body
    codes = [item["code"] for item in body["findings"]]
    assert codes == ["invisible_control"] * (MAX_FINDINGS - 1) + ["over_cap"]


def test_text_handed_back_past_the_limits_is_an_output_error():
    # A literal masked as [SECRET] grows the draft past 100,000 characters.
    text = ("ab " * 200).ljust(100_000, "x")
    raw = stringify(vscode_request(text, profile="secrets", literals=["ab"]))
    assert protocol.handle(raw) == expected("error", [("output_limit_exceeded", 0, 0)])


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


MALFORMED = [
    b"\xff",
    b"[]",
    b'{"text":"x","text":"y"}',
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


HEADER = {"version": 1, "sdkVersion": "1.0.0"}


def CODE(code: str) -> dict[str, Any]:  # noqa: N802 - reads as the finding it builds
    return {"code": code, "start": 0, "end": 0}


DRAFTS_REFUSED = [
    {**HEADER, "action": "block", "findings": [], "text": None},
    {**HEADER, "action": "error", "findings": [], "text": None},
    {**HEADER, "action": "error", "findings": [CODE("over_cap")], "text": "x"},
    {**HEADER, "action": "warn", "findings": [CODE("coverage_partial_encoded")], "text": "x"},
    {**HEADER, "action": "redact", "findings": [CODE("over_cap")], "text": "x"},
    {**HEADER, "action": "allow", "findings": [CODE("finding_limit_exceeded")], "text": "x"},
    {**HEADER, "action": "allow", "findings": [], "text": "x" * 100_001},
    {**HEADER, "action": "warn", "findings": [], "text": None},
]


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
        *DRAFTS_REFUSED,
    ],
)
def test_parse_response_rejects_what_it_cannot_act_on(body):
    with pytest.raises(protocol.ProtocolError):
        protocol.parse_response(json.dumps(body))


@pytest.mark.parametrize("body", DRAFTS_REFUSED)
def test_the_schema_refuses_a_draft_the_reader_refuses(body):
    """B16: completed allow, warn and redact carry bounded text; block, error and
    incomplete checks carry none, not even null."""
    assert not schema_validator("response").is_valid(body)


def test_complete_and_withheld_answers_fit_the_schema_and_the_reader():
    for body in (
        {**HEADER, "action": "warn", "findings": [CODE("pii_email")], "text": "x" * 100_000},
        {**HEADER, "action": "redact", "findings": [], "text": ""},
        {**HEADER, "action": "error", "findings": [CODE("coverage_partial_encoded")]},
        {**HEADER, "action": "block", "findings": [CODE("pii_email"), CODE("over_cap")]},
    ):
        schema_validator("response").validate(body)
        protocol.parse_response(json.dumps(body))


def test_incomplete_codes_are_the_schemas_and_the_catalogues():
    from guardtrellis.detectors import catalogue

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert (
        schema["$defs"]["incompleteCode"]["pattern"] == f"^{protocol.INCOMPLETE_CODE.pattern[:-2]}$"
    )
    assert schema["$defs"]["incompleteCode"]["examples"] == list(INCOMPLETE_CODES)
    assert all(protocol.INCOMPLETE_CODE.match(code) for code in INCOMPLETE_CODES)
    # A scan error says the text was not covered, except the json and tool profiles'
    # verdicts on a text they did read.
    verdicts = {
        "json_invalid",
        "json_non_finite",
        "json_duplicate_key",
        "json_too_deep",
        "json_object_required",
        "json_schema_mismatch",
        "tool_not_allowed",
    }
    incomplete = {code for code in catalogue.CLASS_BY_CODE if protocol.INCOMPLETE_CODE.match(code)}
    assert incomplete <= set(INCOMPLETE_CODES)
    assert incomplete == {
        code
        for code, cls in catalogue.CLASS_BY_CODE.items()
        if cls in ("over_cap", "coverage_partial") or (cls == "scan_error" and code not in verdicts)
    }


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
