"""The editor protocol, ``guardtrellis check --protocol 1`` (docs/spec/protocol-v1.schema.json):
one request on stdin, one schema-valid response on stdout, finding offsets in UTF-16 code
units, unknown request keys answered with an error naming them, and never the checked text
echoed where it was blocked."""

from __future__ import annotations

import json

import pytest

from harness import leaks, spec
from harness.jsonschema_lite import errors

ASTRAL = "\U0001d11e \U0001f600 "  # musical G clef and a face: two UTF-16 units each


def _request(text: str, **changes) -> dict:
    request = {
        "text": text,
        "stage": "input",
        "profile": "secrets",
        "formattedPhones": False,
        "connectionStrings": False,
        "stripeKeys": False,
        "literals": [],
    }
    request.update(changes)
    return request


def _schema(name: str) -> dict:
    whole = spec.protocol_schema()
    return {"$defs": whole["$defs"], "$ref": f"#/$defs/{name}"}


def _check(binary, sandbox, request: dict | bytes, args: tuple[str, ...] = ("--protocol", "1")):
    raw = request if isinstance(request, bytes) else json.dumps(request, ensure_ascii=False).encode()
    return binary.run(["check", *args], sandbox, stdin=raw)


def _utf16(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


@pytest.fixture(autouse=True)
def _needs_protocol(need) -> None:
    need("check_protocol")


def test_request_samples_are_schema_valid() -> None:
    assert errors(_request("x"), _schema("request")) == []


def test_utf16_offsets_on_non_bmp_text(binary, sandbox, canaries, record) -> None:
    canary = canaries.make("github_classic")
    token = canary.secrets[0].value
    prefix = ASTRAL + "note: "
    text = prefix + token + " " + ASTRAL
    result = _check(binary, sandbox, _request(text))
    assert result.returncode == 0, result.err[-300:]
    assert result.stdout.endswith(b"\n") and result.stdout.count(b"\n") == 1, "one response line"
    response = result.json_object()
    assert response is not None and errors(response, _schema("response")) == []
    assert response["action"] == "block" and "text" not in response
    spans = [(f["start"], f["end"]) for f in response["findings"] if f["code"].startswith("secret_")]
    start = _utf16(prefix)
    assert (start, start + _utf16(token)) in spans, "offsets are UTF-16 code units"
    assert leaks.search(canary, "protocol stdout", [result.text, result.err]) == []
    record(kind="protocol", name="UTF-16 offsets on non-BMP text", status="pass")


def test_redaction_keeps_non_bmp_text_and_masks_the_value(binary, sandbox, canaries) -> None:
    canary = canaries.make("email")
    email = canary.secrets[0].value
    prefix = ASTRAL + "mail "
    text = prefix + email + " " + ASTRAL
    result = _check(binary, sandbox, _request(text, profile="privacy"))
    response = result.json_object()
    assert result.returncode == 0 and response is not None and errors(response, _schema("response")) == []
    assert response["action"] == "redact"
    assert ASTRAL in response["text"] and email not in response["text"]
    spans = [(f["start"], f["end"]) for f in response["findings"]]
    assert (_utf16(prefix), _utf16(prefix) + len(email)) in spans


@pytest.mark.parametrize("key", ["fooBar", "newOption"])
def test_unknown_keys_get_an_error_naming_them(binary, sandbox, key: str) -> None:
    result = _check(binary, sandbox, {**_request("hello"), key: True})
    response = result.json_object()
    assert response is not None and errors(response, _schema("response")) == []
    assert response["action"] == "error"
    # "unknown keys get an error that names the key": the key's letters, in any case and
    # with any separators, appear in a finding code (codes are lower-case by the schema).
    letters = "".join(c for c in key.lower() if c.isalnum())
    assert any(letters in f["code"].replace("_", "") for f in response["findings"]), "the error names the unknown key"


PROFILES = [
    ("privacy", {}),
    ("secrets", {}),
    ("audit", {}),
    ("json", {"schema": {"type": "object"}}),
    ("tool", {"schema": {"type": "object"}, "toolName": "search", "allowedToolName": "search"}),
]


@pytest.mark.parametrize("stage", ["input", "output", "retrieval", "tool"])
@pytest.mark.parametrize("profile,extra", PROFILES, ids=[p for p, _ in PROFILES])
def test_every_profile_and_stage_answers_with_a_valid_response(
    binary, sandbox, canaries, profile, extra, stage
) -> None:
    canary = canaries.make("github_classic")
    text = json.dumps({"note": canary.text}) if profile in ("json", "tool") else canary.text
    result = _check(binary, sandbox, _request(text, profile=profile, stage=stage, **extra))
    response = result.json_object()
    assert result.returncode == 0 and response is not None, (result.returncode, result.err[-200:])
    assert errors(response, _schema("response")) == []
    assert ("text" in response) == (response["action"] in ("allow", "warn", "redact"))
    if response["action"] in ("block", "redact", "error"):
        assert leaks.search(canary, "protocol stdout", [result.text]) == []
    assert leaks.search(canary, "protocol stderr", [result.err]) == []


@pytest.mark.parametrize(
    "raw",
    [b"{not json", b"", b"[]", json.dumps({"text": "x"}).encode()],
    ids=["not-json", "empty", "array", "missing-keys"],
)
def test_malformed_requests_fail_without_echo(binary, sandbox, raw: bytes) -> None:
    result = _check(binary, sandbox, raw)
    assert result.returncode != 0
    response = result.json_object()
    assert result.stdout.strip() == b"" or (response is not None and errors(response, _schema("response")) == [])


def test_text_over_the_limit_is_refused_without_echo(binary, sandbox, canaries) -> None:
    canary = canaries.make("github_classic")
    limit = spec.protocol_schema()["$defs"]["request"]["properties"]["text"]["maxLength"]
    text = canary.text + "x" * (limit + 1 - len(canary.text))
    result = _check(binary, sandbox, _request(text))
    response = result.json_object()
    assert result.stdout.strip() == b"" or (response is not None and response["action"] == "error")
    assert leaks.search(canary, "protocol output", [result.text, result.err]) == []


def test_an_unsupported_protocol_is_an_error_response(binary, sandbox) -> None:
    result = _check(binary, sandbox, _request("hello"), ("--protocol", "2"))
    assert result.returncode == 2
    response = result.json_object()
    assert response is not None and errors(response, _schema("response")) == []
    assert response["action"] == "error"
