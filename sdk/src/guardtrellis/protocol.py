"""Editor protocol v1, served by `guardtrellis check --protocol 1`. The wire format is
docs/spec/protocol-v1.schema.json; arms must tolerate finding codes they do not know.

One JSON request in, one JSON response out, exactly as the VS Code arm's runtime bridge
(runtime/policy.py, SDK 0.2.1) speaks it: the same profiles, limits, finding offsets in
UTF-16 code units and compact serialisation, so ``JSON.stringify(JSON.parse(line)) + "\\n"``
reproduces the line. Differences from that bridge, all deliberate:

- A request that is valid apart from unknown keys gets an error response naming each key
  (``unknown_request_key_<name>``) instead of no output, so the arm can say what to update.
- Finding codes are passed through when they fit the schema's pattern, instead of being
  replaced by ``runtime_error`` when the bridge did not list them.
- Past 256 findings the response lists the first 255 and an ``over_cap`` marker.
- Text past the limits gets an error response (``text_limit_exceeded``) instead of no
  output, so an arm sending a whole document can show it was not checked.

``serve`` is the whole command; WS1.3 wires it to the CLI. ``parse_response`` is the
tolerant client side, for Python arms and conformance tests.
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Literal, cast

from .guard import OVER_CAP, Guard, Scanner
from .json_check import JSONScanner
from .models import Finding, Result, Stage
from .scanners import InvisibleScanner, LiteralScanner, PIIScanner, SecretScanner
from .tools import ToolGuard

__all__ = [
    "MAX_REQUEST_BYTES",
    "MAX_RESPONSE_BYTES",
    "MAX_RESPONSE_FINDINGS",
    "MAX_TEXT_BYTES",
    "MAX_TEXT_CHARS",
    "PROFILES",
    "PROTOCOL_VERSION",
    "ProtocolError",
    "Request",
    "TextLimitExceeded",
    "UnknownRequestKeys",
    "Response",
    "ResponseFinding",
    "check",
    "encode",
    "handle",
    "parse_request",
    "parse_response",
    "serve",
]

PROTOCOL_VERSION = 1
MAX_REQUEST_BYTES = 3_000_000
MAX_RESPONSE_BYTES = 1_000_000
MAX_TEXT_CHARS = 100_000
MAX_TEXT_BYTES = 400_000
MAX_RESPONSE_FINDINGS = 256
MAX_LITERALS = 128
PROFILES = ("privacy", "secrets", "audit", "json", "tool")
ACTIONS = ("allow", "warn", "redact", "block", "error")
REQUIRED_KEYS = (
    "text",
    "stage",
    "profile",
    "formattedPhones",
    "connectionStrings",
    "stripeKeys",
    "literals",
)
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_ASTRAL = re.compile("[\U00010000-\U0010ffff]")


class ProtocolError(ValueError):
    """A request or response that is not protocol v1. Carries no payload text."""


class TextLimitExceeded(ProtocolError):
    """A request valid apart from text past the limits (100,000 characters, 400,000 UTF-8
    bytes). ``handle`` answers it with ``text_limit_exceeded`` (class scan_error), so an arm
    that sends a whole document shows that it was not checked; never the text."""


TEXT_LIMIT_EXCEEDED = "text_limit_exceeded"


class UnknownRequestKeys(ProtocolError):
    """A valid request with keys protocol v1 does not define. ``codes`` name each key as a
    finding code (``unknown_request_key_<snake_case>``), or generically when the key is not
    a short identifier; never the text."""

    def __init__(self, codes: tuple[str, ...]):
        super().__init__("Unknown request keys")
        self.codes = codes


OPTIONAL_KEYS = ("schema", "toolName", "allowedToolName")
_KEY_NAME = re.compile(r"[A-Za-z][A-Za-z0-9]{0,39}")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
UNKNOWN_KEY = "unknown_request_key"


def _unknown_key_code(key: str) -> str:
    """A finding code naming ``key``, within the schema's code pattern (64 characters at
    most); the generic code when the key cannot be named that way."""
    if not _KEY_NAME.fullmatch(key):
        return UNKNOWN_KEY
    code = f"{UNKNOWN_KEY}_{_CAMEL.sub('_', key).lower()}"
    return code if _CODE.fullmatch(code) else UNKNOWN_KEY


@dataclass(frozen=True)
class Request:
    text: str = field(repr=False)
    stage: Stage
    profile: str
    formatted_phones: bool
    connection_strings: bool
    stripe_keys: bool
    literals: tuple[str, ...] = field(repr=False)
    schema: dict[str, Any] | None = field(default=None, repr=False)
    tool_name: str | None = field(default=None, repr=False)
    allowed_tool_name: str | None = field(default=None, repr=False)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("Duplicate key")
        result[key] = value
    return result


def _reject_constant(_: str) -> Any:
    raise ProtocolError("Non-finite number")


def _utf8_size(text: str) -> int:
    try:
        return len(text.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        raise ProtocolError("Text is not valid Unicode") from None


def _load(raw: bytes | str, limit: int) -> Any:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="strict")
    if not isinstance(raw, bytes) or len(raw) > limit:
        raise ProtocolError("Packet too large")
    try:
        return json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, RecursionError, json.JSONDecodeError):
        raise ProtocolError("Packet is not one JSON value") from None


def parse_request(raw: bytes | str) -> Request:
    """Validate one protocol v1 request against the schema and the 400,000-byte text limit.

    A malformed request raises ProtocolError. A request that is valid apart from keys the
    schema does not define raises UnknownRequestKeys, which ``handle`` answers with an
    error response naming them, so a newer arm's option is never dropped silently.
    """
    value = _load(raw, MAX_REQUEST_BYTES)
    if not isinstance(value, dict) or not set(REQUIRED_KEYS) <= value.keys():
        raise ProtocolError("Request must be an object with every required key")
    text = value["text"]
    if not isinstance(text, str):
        raise ProtocolError("Invalid text")
    too_long = len(text) > MAX_TEXT_CHARS or _utf8_size(text) > MAX_TEXT_BYTES
    stage = value["stage"]
    if not isinstance(stage, str) or stage not in {item.value for item in Stage}:
        raise ProtocolError("Invalid stage")
    profile = value["profile"]
    if not isinstance(profile, str) or profile not in PROFILES:
        raise ProtocolError("Invalid profile")
    flags = ("formattedPhones", "connectionStrings", "stripeKeys")
    if any(type(value[flag]) is not bool for flag in flags):
        raise ProtocolError("Invalid flag")
    literals = value["literals"]
    if (
        not isinstance(literals, list)
        or len(literals) > MAX_LITERALS
        or any(
            not isinstance(item, str) or not 1 <= len(item) <= 1024 or _utf8_size(item) > 4096
            for item in literals
        )
    ):
        raise ProtocolError("Invalid literals")
    schema = value.get("schema")
    if "schema" in value:
        if not isinstance(schema, dict):
            raise ProtocolError("Invalid schema")
        try:
            dumped = json.dumps(schema, ensure_ascii=False, allow_nan=False)
        except (ValueError, RecursionError):
            raise ProtocolError("Invalid schema") from None
        _utf8_size(dumped)
    names: dict[str, str | None] = {}
    for key in ("toolName", "allowedToolName"):
        name = value.get(key)
        if key in value and (
            not isinstance(name, str) or not 1 <= len(name) <= 128 or _utf8_size(name) > 512
        ):
            raise ProtocolError("Invalid tool name")
        names[key] = name
    unknown = set(value) - set(REQUIRED_KEYS) - set(OPTIONAL_KEYS)
    if unknown:
        codes = sorted({_unknown_key_code(key) for key in unknown})
        raise UnknownRequestKeys(tuple(codes[:MAX_RESPONSE_FINDINGS]))
    if too_long:
        raise TextLimitExceeded("Text past the protocol's limit")
    return Request(
        text,
        Stage(stage),
        profile,
        value["formattedPhones"],
        value["connectionStrings"],
        value["stripeKeys"],
        tuple(literals),
        schema,
        names["toolName"],
        names["allowedToolName"],
    )


def _scan(request: Request) -> Result:
    scanners: list[Scanner] = [
        SecretScanner(
            connection_strings=request.connection_strings, stripe_keys=request.stripe_keys
        )
    ]
    if request.literals:
        scanners.append(LiteralScanner(request.literals))
    if request.profile == "tool":
        if request.tool_name is None or request.allowed_tool_name is None:
            raise ValueError("The tool profile needs both tool names")
        if request.schema is None:
            raise ValueError("The tool profile needs a schema")
        tool = ToolGuard({request.allowed_tool_name: request.schema}, argument_scanners=scanners)
        return tool.validate(request.tool_name, request.text).validation
    if request.profile == "json":
        scanners.append(JSONScanner(request.schema))
    elif request.profile == "audit":
        scanners.append(InvisibleScanner())
    elif request.profile == "privacy":
        mode = "formatted" if request.formatted_phones else "contiguous"
        scanners.append(PIIScanner(phone_mode=cast(Literal["contiguous", "formatted"], mode)))
    # Only the requested stage is configured, so every check runs on the local draft.
    chosen = {stage: scanners if stage == request.stage else [] for stage in Stage}
    guard = Guard(
        input_scanners=chosen[Stage.INPUT],
        output_scanners=chosen[Stage.OUTPUT],
        retrieval_scanners=chosen[Stage.RETRIEVAL],
        tool_scanners=chosen[Stage.TOOL],
    )
    return guard.scan(request.text, stage=request.stage)


def _sdk_version() -> str:
    from . import __version__

    return __version__


def _failure(*codes: str) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "sdkVersion": _sdk_version(),
        "action": "error",
        "findings": [{"code": code, "start": 0, "end": 0} for code in codes],
    }


class _Utf16:
    """Python character offsets to UTF-16 code unit offsets, as VS Code ranges use."""

    def __init__(self, text: str):
        self.astral = [match.start() for match in _ASTRAL.finditer(text)]

    def __call__(self, index: int) -> int:
        return index + bisect.bisect_left(self.astral, index)


def _response(request: Request, result: Result) -> dict[str, Any]:
    findings = list(result.findings)
    if len(findings) > MAX_RESPONSE_FINDINGS:
        kept = [item for item in findings if item.code != OVER_CAP]
        findings = [*kept[: MAX_RESPONSE_FINDINGS - 1], Finding(OVER_CAP)]
    utf16 = _Utf16(request.text) if any(item.start is not None for item in findings) else None
    listed = []
    for item in findings:
        start = end = 0
        if utf16 and item.revision == 0 and item.start is not None and item.end is not None:
            start, end = utf16(item.start), utf16(item.end)
        code = item.code if _CODE.match(item.code) else "runtime_error"
        listed.append({"code": code, "start": start, "end": end})
    response: dict[str, Any] = {
        "version": PROTOCOL_VERSION,
        "sdkVersion": _sdk_version(),
        "action": result.action.value,
        "findings": listed,
    }
    if result.accepted:
        checked = result.require_text()
        if len(checked) > MAX_TEXT_CHARS or _utf8_size(checked) > MAX_TEXT_BYTES:
            return _failure("output_limit_exceeded")
        response["text"] = checked
    return response


def check(request: Request) -> dict[str, Any]:
    """The response object for a valid request. Never raises for policy or scan problems:
    a bad schema or tool configuration is ``invalid_policy``, anything else ``runtime_error``.
    """
    try:
        return _response(request, _scan(request))
    except ValueError:
        return _failure("invalid_policy")
    except Exception:
        return _failure("runtime_error")


def encode(response: Mapping[str, Any]) -> bytes:
    """One line, byte for byte what ``JSON.stringify`` writes for the same object."""
    line = json.dumps(response, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return (line + "\n").encode("utf-8")


def handle(raw: bytes | str) -> bytes:
    """Answer one request. Raises ProtocolError for a malformed request (no output); a
    request with unknown keys, or with text past the limits, gets an error response that
    names them."""
    try:
        request = parse_request(raw)
    except UnknownRequestKeys as unknown:
        return encode(_failure(*unknown.codes))
    except TextLimitExceeded:
        return encode(_failure(TEXT_LIMIT_EXCEEDED))
    serialized = encode(check(request))
    if len(serialized) > MAX_RESPONSE_BYTES:
        serialized = encode(_failure("output_limit_exceeded"))
    return serialized


def serve(stdin: BinaryIO, stdout: BinaryIO) -> int:
    """Read one request and write one response. Exit status: 0 when a response was
    written, 2 for a malformed request (nothing written), 3 when writing failed."""
    try:
        serialized = handle(stdin.read(MAX_REQUEST_BYTES + 1))
    except (ProtocolError, OSError):
        return 2
    try:
        stdout.write(serialized)
        stdout.flush()
    except OSError:
        return 3
    return 0


# --- Client side ------------------------------------------------------------------------


@dataclass(frozen=True)
class ResponseFinding:
    code: str
    start: int
    end: int


@dataclass(frozen=True)
class Response:
    version: int
    sdk_version: str
    action: str
    findings: tuple[ResponseFinding, ...]
    text: str | None = field(default=None, repr=False)


def parse_response(raw: bytes | str) -> Response:
    """Read a protocol v1 response as an arm should: unknown keys and finding codes are
    tolerated; an unknown action, a wrong version or a malformed finding is not."""
    value = _load(raw, MAX_RESPONSE_BYTES)
    if not isinstance(value, dict) or value.get("version") != PROTOCOL_VERSION:
        raise ProtocolError("Not a protocol v1 response")
    sdk_version, action, findings = (
        value.get("sdkVersion"),
        value.get("action"),
        value.get("findings"),
    )
    if not isinstance(sdk_version, str) or action not in ACTIONS:
        raise ProtocolError("Invalid response header")
    if not isinstance(findings, list) or len(findings) > MAX_RESPONSE_FINDINGS:
        raise ProtocolError("Invalid findings")
    parsed = []
    for item in findings:
        if not isinstance(item, dict):
            raise ProtocolError("Invalid finding")
        code, start, end = item.get("code"), item.get("start"), item.get("end")
        if not isinstance(code, str) or not _CODE.match(code):
            raise ProtocolError("Invalid finding code")
        if type(start) is not int or type(end) is not int or not 0 <= start <= end:
            raise ProtocolError("Invalid finding span")
        parsed.append(ResponseFinding(code, start, end))
    text = value.get("text")
    if text is not None and not isinstance(text, str):
        raise ProtocolError("Invalid text")
    if (text is None) == (action in ("allow", "warn", "redact")):
        raise ProtocolError("Text must accompany exactly the accepted actions")
    return Response(PROTOCOL_VERSION, sdk_version, action, tuple(parsed), text)
