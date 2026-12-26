"""Payloads cover every host event of the table and match the hosts' schemas."""

from __future__ import annotations

import json

import pytest

from harness import jsonschema_lite, payloads, spec
from harness.canaries import CanaryFactory


def test_every_table_event_has_a_variant_and_every_variant_a_builder() -> None:
    for host in spec.hosts():
        for event in spec.host_events(host):
            assert payloads.variants(host, event), (host, event)
    for variant in payloads.VARIANTS:
        assert variant.id in payloads.BUILDERS
        assert variant.event_key in spec.host_events(variant.host)
        assert variant.channel in (None, "prompt", "file_read", "tool_args", "tool_output")


@pytest.mark.parametrize("variant", payloads.VARIANTS, ids=lambda v: v.id)
def test_payloads_validate_against_the_host_schema(variant, sandbox) -> None:
    canary = CanaryFactory(21).make("github_classic")
    planted = sandbox.plant("notes.txt", canary.text) if variant.name == "mention" else None
    event = payloads.build(variant, sandbox, canary.text, path=planted)  # validates
    decoded = json.loads(event.encode())
    assert decoded == event.payload
    if planted is not None:  # the payload names the file; the client reads it by itself
        assert "@notes.txt" in event.payload["prompt"]
    elif spec.kind_of(variant.host, variant.event_key) != "file_read_pre":
        assert canary.secrets[0].value in event.encode().decode()


def test_a_payload_missing_a_required_field_is_rejected(sandbox) -> None:
    variant = payloads.variants("claude-code", "PreToolUse")[0]
    event = payloads.build(variant, sandbox, "hello")
    del event.payload["tool_input"]
    with pytest.raises(AssertionError, match="missing required"):
        jsonschema_lite.validate(event.payload, spec.payload_schema("claude-code", "PreToolUse"))


def test_raw_fragments_are_spliced_when_encoding(sandbox) -> None:
    variant = payloads.variants("claude-code", "PostToolUse")[2]
    event = payloads.build(variant, sandbox, "hello")
    event.payload["tool_response"].append({"type": "text", "n": "@@BIG@@"})
    event.raw["@@BIG@@"] = "1" * 5000
    assert ('"n": ' + "1" * 5000) in event.encode().decode()


def test_protocol_schema_accepts_a_documented_response_and_rejects_extras() -> None:
    schema = spec.protocol_schema()
    response = {"$defs": schema["$defs"], "$ref": "#/$defs/response"}
    good = {
        "version": 1,
        "sdkVersion": "0.3.0",
        "action": "block",
        "findings": [{"code": "secret_x", "start": 0, "end": 4}],
    }
    jsonschema_lite.validate(good, response)
    with pytest.raises(AssertionError):
        jsonschema_lite.validate({**good, "extra": 1}, response)
    with pytest.raises(AssertionError):
        jsonschema_lite.validate({**good, "findings": [{"code": "Bad Code", "start": 0, "end": 1}]}, response)
    # A draft only from a complete check (B16).
    drafted = {**good, "action": "warn", "text": "x"}
    jsonschema_lite.validate(drafted, response)
    incomplete = [{"code": "mask_limit_exceeded", "start": 0, "end": 0}]
    with pytest.raises(AssertionError):
        jsonschema_lite.validate({**drafted, "findings": incomplete}, response)


def test_lite_validator_agrees_with_jsonschema_when_available(sandbox) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    for variant in payloads.VARIANTS:
        event = payloads.build(variant, sandbox, "text", check=False)
        schema = spec.payload_schema(variant.host, variant.event_key)
        assert not list(jsonschema.Draft202012Validator(schema).iter_errors(event.payload))
        assert not jsonschema_lite.errors(event.payload, schema)
