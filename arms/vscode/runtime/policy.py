#!/usr/bin/env python3
"""Run one local GuardTrellis policy over a bounded UTF-8 request."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any


def _runtime_status(code: bytes) -> int:
    try:
        sys.stderr.buffer.write(code + b"\n")
        sys.stderr.buffer.flush()
    except OSError:
        pass
    return 3


try:
    from guardtrellis import (
        Action,
        Guard,
        InvisibleScanner,
        JSONScanner,
        LiteralScanner,
        PIIScanner,
        Result,
        Scanner,
        SecretScanner,
        Stage,
        ToolGuard,
        __version__,
    )
except Exception:
    raise SystemExit(_runtime_status(b"runtime_unavailable")) from None

SDK_VERSION = "0.2.1"
MAX_REQUEST_BYTES = 3_000_000
MAX_RESPONSE_BYTES = 1_000_000
MAX_TEXT_BYTES = 400_000
MAX_TEXT_CHARACTERS = 100_000
MAX_FINDINGS = 256
PROFILES = frozenset(("privacy", "secrets", "audit", "json", "tool"))
REQUIRED_KEYS = {
    "text", "stage", "profile", "formattedPhones", "connectionStrings", "stripeKeys", "literals",
}
OPTIONAL_KEYS = {"schema", "toolName", "allowedToolName"}
FINDING_CODES = frozenset((
    "secret_github_classic", "secret_github_fine_grained", "secret_aws_access_key_id",
    "secret_private_key", "secret_postgresql_uri", "secret_mongodb_uri",
    "secret_stripe_secret_test", "secret_stripe_secret_live", "secret_stripe_restricted_test",
    "secret_stripe_restricted_live", "pii_email", "pii_phone", "pii_ssn", "invisible_control",
    "literal_match", "json_invalid", "json_duplicate_key", "json_non_finite", "json_too_deep",
    "json_object_required", "json_schema_mismatch", "json_schema_work_limit", "tool_not_allowed",
    "text_limit_exceeded", "finding_limit_exceeded", "connection_string_limit_exceeded",
    "connection_string_configuration_error", "stripe_key_limit_exceeded", "scanner_error",
))


@dataclass(frozen=True)
class Request:
    text: str
    stage: Stage
    profile: str
    formatted_phones: bool
    connection_strings: bool
    stripe_keys: bool
    literals: list[str]
    schema: dict[str, Any] | None
    tool_name: str | None
    allowed_tool_name: str | None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_constant(_: str) -> Any:
    raise ValueError


def _encoded_size(text: str) -> int:
    return len(text.encode("utf-8", errors="strict"))


def _request(raw: bytes) -> Request:
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError
    value = json.loads(
        raw.decode("utf-8", errors="strict"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )
    if not isinstance(value, dict) or not REQUIRED_KEYS <= value.keys() <= REQUIRED_KEYS | OPTIONAL_KEYS:
        raise ValueError

    text = value["text"]
    if not isinstance(text, str) or len(text) > MAX_TEXT_CHARACTERS or _encoded_size(text) > MAX_TEXT_BYTES:
        raise ValueError
    profile = value["profile"]
    if not isinstance(profile, str) or profile not in PROFILES:
        raise ValueError
    if any(type(value[flag]) is not bool for flag in ("formattedPhones", "connectionStrings", "stripeKeys")):
        raise ValueError

    literals = value["literals"]
    if not isinstance(literals, list) or len(literals) > 128 or any(
        not isinstance(item, str) or not 1 <= len(item) <= 1024 or _encoded_size(item) > 4096
        for item in literals
    ):
        raise ValueError
    schema = value.get("schema")
    if "schema" in value and not isinstance(schema, dict):
        raise ValueError
    if schema is not None:
        _encoded_size(json.dumps(schema, ensure_ascii=False, allow_nan=False))
    for key in ("toolName", "allowedToolName"):
        if key in value:
            name = value[key]
            if not isinstance(name, str) or not 1 <= len(name) <= 128 or _encoded_size(name) > 512:
                raise ValueError

    return Request(
        text, Stage(value["stage"]), profile, value["formattedPhones"], value["connectionStrings"],
        value["stripeKeys"], literals, schema, value.get("toolName"), value.get("allowedToolName"),
    )


def _run(request: Request) -> Result:
    scanners: list[Scanner] = [SecretScanner(
        connection_strings=request.connection_strings,
        stripe_keys=request.stripe_keys,
    )]
    if request.literals:
        scanners.append(LiteralScanner(request.literals))

    if request.profile == "tool":
        if request.tool_name is None or request.allowed_tool_name is None or request.schema is None:
            raise ValueError
        tool = ToolGuard({request.allowed_tool_name: request.schema}, argument_scanners=scanners)
        return tool.validate(request.tool_name, request.text).validation
    if request.profile == "json":
        scanners.append(JSONScanner(request.schema))
    elif request.profile == "audit":
        scanners.append(InvisibleScanner())
    elif request.profile == "privacy":
        scanners.append(PIIScanner(phone_mode="formatted" if request.formatted_phones else "contiguous"))

    # Configure only the stage selected by the user. All checks run on the local draft.
    guard = Guard(**{f"{request.stage.value}_scanners": scanners})
    return guard.scan(request.text, stage=request.stage)


def _failure(code: str) -> dict[str, Any]:
    return {
        "version": 1, "sdkVersion": SDK_VERSION, "action": "error",
        "findings": [{"code": code, "start": 0, "end": 0}],
    }


def _response(request: Request, result: Result) -> dict[str, Any]:
    if len(result.findings) > MAX_FINDINGS:
        return _failure("finding_limit_exceeded")

    # VS Code ranges address UTF-16 units. SDK findings address Unicode code points.
    offsets = [0]
    if any(finding.start is not None for finding in result.findings):
        for character in request.text:
            offsets.append(offsets[-1] + (2 if ord(character) > 0xFFFF else 1))

    findings = []
    for finding in result.findings:
        code = finding.code if finding.code in FINDING_CODES else "runtime_error"
        start, end = 0, 0
        if finding.revision == 0 and finding.start is not None and finding.end is not None:
            start, end = offsets[finding.start], offsets[finding.end]
        findings.append({"code": code, "start": start, "end": end})

    response: dict[str, Any] = {
        "version": 1, "sdkVersion": SDK_VERSION, "action": result.action.value, "findings": findings,
    }
    if result.accepted:
        checked = result.require_text()
        if len(checked) > MAX_TEXT_CHARACTERS or _encoded_size(checked) > MAX_TEXT_BYTES:
            return _failure("output_limit_exceeded")
        response["text"] = checked
    return response


def _serialize(response: dict[str, Any]) -> bytes:
    return (json.dumps(response, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")


def main() -> int:
    if __version__ != SDK_VERSION:
        return _runtime_status(b"runtime_incompatible")
    try:
        request = _request(sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1))
    except (ValueError, OSError, RecursionError):
        return 2

    try:
        response = _response(request, _run(request))
        serialized = _serialize(response)
        if len(serialized) > MAX_RESPONSE_BYTES:
            serialized = _serialize(_failure("output_limit_exceeded"))
    except ValueError:
        serialized = _serialize(_failure("invalid_policy"))
    except Exception:
        serialized = _serialize(_failure("runtime_error"))

    try:
        sys.stdout.buffer.write(serialized)
        sys.stdout.buffer.flush()
    except OSError:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
