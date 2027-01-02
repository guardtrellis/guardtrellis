"""Editor protocol v1, served by `guardtrellis check --protocol 1`. The wire format is
docs/spec/protocol-v1.schema.json; arms must tolerate finding codes they do not know.

One JSON request in, one JSON response out, with finding offsets in UTF-16 code units and
compact serialisation, so ``JSON.stringify(JSON.parse(line)) + "\\n"`` reproduces the line.

**What decides.** The engine, on the hooks' decision path: ``engine.decide`` with the
built-in detectors. The text is at most 100,000 characters and 400,000 UTF-8 bytes (the v1
limits); past either, the answer is ``error`` with ``text_limit_exceeded`` and no text. A
request over 3,000,000 bytes gets ``error`` with ``packet_limit_exceeded`` from ``serve``.
Past the finding cap (more than 256 findings, or a cap code among them), whatever the
decision, the answer is the pinned v1 one, as 0.2.1 gave it: ``error`` with
``finding_limit_exceeded`` alone, no position and no text. That is guard's default mode, the
command's; a caller that enabled ``guard.capped_findings()`` gets the capped list instead:
the first 255 findings (the first of every scan_error and coverage_partial code among them)
and an ``over_cap`` marker, with ``error`` for allow, warn or redact and ``block`` kept.

Only a complete check hands text back: an ``allow``, ``warn`` or ``redact`` whose findings
say the check did not cover the whole text (``INCOMPLETE_CODE``: past the finding cap,
partial coverage, a limit, budget or deadline reached, a failure, input not scanned) becomes
``error`` with those findings and no text, and a text to hand back past the limits becomes
``error`` with ``output_limit_exceeded``.

- The event kind: a draft a person is about to send (stage ``input``) is judged like
  ``tool_output``: the text is masked before it leaves the editor (secrets under every
  blocking policy, personal details under ``privacy``; ``audit`` only warns). Any other stage
  is a ``file_read_content``. An automatic check (``automatic: true``, the editor checking an
  open file unasked) is always a ``file_read_content``.
- The origin: ``editor`` for a check a person asked for. An automatic check is decided
  like an agent's event (origin ``hook``, no file path), so inline suppression markers in
  the text never hide its findings; the allowlist still applies.
- The profile names the decision-table policy: ``privacy``, ``secrets`` and ``audit`` the
  policies of those names; ``json`` and ``tool``: ``secrets``, plus validation of the
  whole text as JSON (and, for ``tool``, of the tool name and that it is an object), whose
  codes are class scan_error, so they block.
- When the decision is ``redact``, the response's text is the engine's masked text.

The engine always runs its URI and Stripe detectors, as for the hooks, so
``connectionStrings`` and ``stripeKeys`` are accepted but no longer turn them off.
``formattedPhones`` uses the formatted phone pattern; ``literals`` are one more detector
(``literal_match``, class secret, case-sensitive). Given ``load_config`` (a policy name to
an effective config, ``config.load_effective``), the config's managed floors, allowlist and
inline suppressions apply as for a hook; the CLI loads it for its working directory.

Differences from the VS Code arm's 0.2.1 bridge (runtime/policy.py), all deliberate:

- The decision is the engine's (above), not the 0.2.1 scanner's: personal details under
  ``privacy`` block instead of being masked.
- A request that is valid apart from unknown keys, or apart from text past the limits, gets
  an error response naming why (``unknown_request_key_<name>``, ``text_limit_exceeded``)
  instead of no output, so the arm can say what to change; so does an oversized packet.
- Finding codes are passed through when they fit the schema's pattern, instead of being
  replaced by ``runtime_error`` when the bridge did not list them.

``serve`` is the whole command (``cli/check.py``). ``parse_response`` is the tolerant
client side, for Python arms and conformance tests.
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, BinaryIO

from .guard import FINDING_LIMIT_EXCEEDED, OVER_CAP, capped_findings_enabled
from .models import Action, Finding, Stage

if TYPE_CHECKING:
    from .config import EffectiveConfig

__all__ = [
    "MAX_REQUEST_BYTES",
    "MAX_RESPONSE_BYTES",
    "MAX_RESPONSE_FINDINGS",
    "PROFILES",
    "PROTOCOL_VERSION",
    "EVENT_KIND",
    "KIND_BY_STAGE",
    "Outcome",
    "POLICY_BY_PROFILE",
    "ProtocolError",
    "Request",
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
# The v1 text limits, for the request's text and the text a response hands back.
MAX_TEXT_CHARS = 100_000
MAX_TEXT_BYTES = 400_000
# The text comes back whole for allow and warn, so a response may be as large as the
# request, plus the header and up to 256 findings.
MAX_RESPONSE_BYTES = MAX_REQUEST_BYTES + 100_000
MAX_RESPONSE_FINDINGS = 256
MAX_LITERALS = 128
PROFILES = ("privacy", "secrets", "audit", "json", "tool")
# The decision-table policy each profile names; json and tool add their validation.
POLICY_BY_PROFILE = {
    "privacy": "privacy",
    "secrets": "secrets",
    "audit": "audit",
    "json": "secrets",
    "tool": "secrets",
}
# What an editor check is to the engine: a draft about to be sent is judged like tool output
# (masked before it leaves the editor); other text a person checks, and every automatic
# check, is a file's content.
EVENT_KIND = "file_read_content"
KIND_BY_STAGE = {
    "input": "tool_output",
    "output": EVENT_KIND,
    "retrieval": EVENT_KIND,
    "tool": EVENT_KIND,
}
ORIGIN = "editor"
# An automatic check is not asked for: decided like an agent's event, without a file path,
# so no inline marker in the text can hide a finding.
AUTOMATIC_ORIGIN = "hook"
ACTIONS = ("allow", "warn", "redact", "block", "error")
ACCEPTED = ("allow", "warn", "redact")
# Codes that say a check did not cover the whole text (classes over_cap and coverage_partial,
# and every scan_error but the json and tool verdicts): the schema's $defs.incompleteCode. A
# response with one never carries text.
INCOMPLETE_CODE = re.compile(
    r"(over_cap|coverage_partial_[a-z0-9_]+"
    r"|[a-z0-9_]+_(limit_exceeded|budget_exceeded|timeout|error)|deadline_exceeded"
    r"|json_schema_work_limit|invalid_[a-z0-9_]+|event_[a-z0-9_]+"
    r"|unknown_request_key(_[a-z0-9_]+)?)\Z"
)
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


class UnknownRequestKeys(ProtocolError):
    """A valid request with keys protocol v1 does not define. ``codes`` name each key as a
    finding code (``unknown_request_key_<snake_case>``), or generically when the key is not
    a short identifier; never the text."""

    def __init__(self, codes: tuple[str, ...]):
        super().__init__("Unknown request keys")
        self.codes = codes


OPTIONAL_KEYS = ("schema", "toolName", "allowedToolName", "automatic")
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
    automatic: bool = False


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
    """Validate one protocol v1 request against the schema and the 3,000,000-byte limit.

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
    _utf8_size(text)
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
    automatic = value.get("automatic", False)
    if type(automatic) is not bool:
        raise ProtocolError("Invalid flag")
    unknown = set(value) - set(REQUIRED_KEYS) - set(OPTIONAL_KEYS)
    if unknown:
        codes = sorted({_unknown_key_code(key) for key in unknown})
        raise UnknownRequestKeys(tuple(codes[:MAX_RESPONSE_FINDINGS]))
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
        automatic,
    )


LoadConfig = Callable[[str], "EffectiveConfig | None"]


@dataclass(frozen=True)
class Outcome:
    """What one request decided: a protocol action (``allow``, ``warn``, ``redact`` or
    ``block``), the findings in original-text positions, and the text that may go back."""

    action: str
    findings: Sequence[Finding]
    text: str | None = field(default=None, repr=False)


def _detectors(request: Request) -> tuple[Any, ...]:
    """The engine's built-in detectors, with formatted phones and the request's literals."""
    from . import engine
    from .detectors import catalogue
    from .scanners import LiteralScanner, PIIScanner

    detectors = list(engine.default_detectors())
    if request.formatted_phones:
        detectors = [
            engine.Detector(
                item.name,
                item.classes,
                lambda: PIIScanner(action=Action.BLOCK, phone_mode="formatted"),
                item.normalized,
                item.window_chars,
            )
            if item.name == "pii"
            else item
            for item in detectors
        ]
    if request.literals:
        literals = request.literals
        detectors.append(
            engine.Detector(
                "literals",
                frozenset({catalogue.finding_class("literal_match")}),
                lambda: LiteralScanner(literals, action=Action.BLOCK),
            )
        )
    return tuple(detectors)


def _validate(request: Request) -> tuple[Finding, ...]:
    """The json and tool profiles' checks of the whole text: codes only, no spans. A bad
    schema or missing tool setting raises ValueError (``invalid_policy``)."""
    from .json_check import JSONScanner

    if request.profile == "tool":
        if request.tool_name is None or request.allowed_tool_name is None:
            raise ValueError("The tool profile needs both tool names")
        if request.schema is None:
            raise ValueError("The tool profile needs a schema")
        scanner = JSONScanner(request.schema, require_object=True)
        if request.tool_name != request.allowed_tool_name:
            return (Finding("tool_not_allowed"),)
    elif request.profile == "json":
        scanner = JSONScanner(request.schema)
    else:
        return ()
    # JSONScanner reports codes without spans; the engine's findings carry the positions.
    return scanner.scan(request.text, stage=Stage.TOOL).findings


def _scan(request: Request, load_config: LoadConfig | None = None) -> Outcome:
    from . import engine
    from .detectors import catalogue

    policy = POLICY_BY_PROFILE[request.profile]
    kind = EVENT_KIND if request.automatic else KIND_BY_STAGE[request.stage.value]
    validation = _validate(request)
    config = load_config(policy) if load_config is not None else None
    rules: dict[str, Any] = {"config": config} if config is not None else {"policy": policy}
    decision = engine.decide(
        request.text,
        kind=kind,
        origin=AUTOMATIC_ORIGIN if request.automatic else ORIGIN,
        detectors=_detectors(request),
        **rules,
    )
    classes = [cls for cls, _ in decision.classes]
    classes += [catalogue.finding_class(item.code) for item in validation]
    # The engine's own resolution over every class, so validation weighs in exactly as a
    # finding of its class would.
    action = engine.resolve_action(classes=classes, kind=kind, **rules).value
    findings = [*validation, *decision.findings]
    if action in ("allow", "log", "warn"):
        # No editor event logs; were a policy to ask for it, the person still sees why.
        return Outcome("warn" if action == "log" else action, findings, request.text)
    if action == "redact" and decision.action.value == "redact":
        return Outcome(action, findings, decision.text)
    return Outcome("block", findings)


def _sdk_version() -> str:
    from . import __version__
    from ._semver import to_semver

    return to_semver(__version__)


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


def _listed(findings: Sequence[Finding]) -> list[Finding]:
    """At most MAX_RESPONSE_FINDINGS: past it the first ones, with the first finding of
    every scan_error and coverage_partial code among them, and an ``over_cap`` marker last."""
    from .detectors import catalogue

    marked = any(item.code == OVER_CAP for item in findings)
    kept = [item for item in findings if item.code != OVER_CAP]
    if not marked and len(kept) <= MAX_RESPONSE_FINDINGS:
        return kept
    limit = MAX_RESPONSE_FINDINGS - 1
    keep: set[int] = set()
    seen: set[str] = set()
    for index, item in enumerate(kept):
        reason = catalogue.finding_class(item.code) in ("scan_error", "coverage_partial")
        if item.code not in seen and reason:
            seen.add(item.code)
            keep.add(index)
    for index in range(len(kept)):
        if len(keep) >= limit:
            break
        keep.add(index)
    return [*(kept[index] for index in sorted(keep)[:limit]), Finding(OVER_CAP)]


def _response(request: Request, outcome: Outcome) -> dict[str, Any]:
    findings = outcome.findings
    past_cap = len(findings) > MAX_RESPONSE_FINDINGS or any(
        item.code in (OVER_CAP, FINDING_LIMIT_EXCEEDED) for item in findings
    )
    if past_cap and not capped_findings_enabled():
        # Past the finding cap in guard's default (0.2.1) mode, whatever the decision: the
        # pinned v1 answer. A caller that enabled the capped collector gets its capped list.
        return _failure(FINDING_LIMIT_EXCEEDED)
    findings = _listed(findings)
    utf16 = _Utf16(request.text) if any(item.start is not None for item in findings) else None
    listed: list[dict[str, Any]] = []
    for item in findings:
        start = end = 0
        if utf16 and item.revision == 0 and item.start is not None and item.end is not None:
            start, end = utf16(item.start), utf16(item.end)
        code = item.code if _CODE.match(item.code) else "runtime_error"
        listed.append({"code": code, "start": start, "end": end})
    action = outcome.action
    if action in ACCEPTED and any(INCOMPLETE_CODE.match(item["code"]) for item in listed):
        # An incomplete check hands back no draft: its findings say why.
        action = "error"
    response: dict[str, Any] = {
        "version": PROTOCOL_VERSION,
        "sdkVersion": _sdk_version(),
        "action": action,
        "findings": listed,
    }
    if action in ACCEPTED:
        if outcome.text is None:
            raise RuntimeError("An accepted outcome carries its text")
        if len(outcome.text) > MAX_TEXT_CHARS or _utf8_size(outcome.text) > MAX_TEXT_BYTES:
            return _failure("output_limit_exceeded")
        response["text"] = outcome.text
    return response


def check(request: Request, *, load_config: LoadConfig | None = None) -> dict[str, Any]:
    """The response object for a valid request. Never raises for policy or scan problems:
    text past the limits is ``text_limit_exceeded``, a bad schema or tool configuration
    ``invalid_policy``, anything else (a config that cannot be loaded included)
    ``runtime_error``.
    """
    try:
        if len(request.text) > MAX_TEXT_CHARS or _utf8_size(request.text) > MAX_TEXT_BYTES:
            return _failure("text_limit_exceeded")
        return _response(request, _scan(request, load_config))
    except ValueError:
        return _failure("invalid_policy")
    except Exception:
        return _failure("runtime_error")


def encode(response: Mapping[str, Any]) -> bytes:
    """One line, byte for byte what ``JSON.stringify`` writes for the same object."""
    line = json.dumps(response, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return (line + "\n").encode("utf-8")


def handle(raw: bytes | str, *, load_config: LoadConfig | None = None) -> bytes:
    """Answer one request. Raises ProtocolError for a malformed request (no output); a
    request with unknown keys gets an error response that names them."""
    try:
        request = parse_request(raw)
    except UnknownRequestKeys as unknown:
        return encode(_failure(*unknown.codes))
    serialized = encode(check(request, load_config=load_config))
    if len(serialized) > MAX_RESPONSE_BYTES:
        serialized = encode(_failure("output_limit_exceeded"))
    return serialized


def serve(stdin: BinaryIO, stdout: BinaryIO, *, load_config: LoadConfig | None = None) -> int:
    """Read one request and write one response. Exit status: 0 when a response was
    written (``packet_limit_exceeded`` for a request over MAX_REQUEST_BYTES, read no
    further), 2 for a malformed request (nothing written), 3 when writing failed."""
    try:
        raw = stdin.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            serialized = encode(_failure("packet_limit_exceeded"))
        else:
            serialized = handle(raw, load_config=load_config)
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
    tolerated; an unknown action, a wrong version or a malformed finding is not, nor is a
    ``text`` key (even null) beside block or error, missing or past the limits beside allow,
    warn or redact, or beside an incomplete-check code."""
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
    if action not in ACCEPTED:
        if "text" in value:
            raise ProtocolError("Text must accompany exactly the accepted actions")
    elif any(INCOMPLETE_CODE.match(item.code) for item in parsed):
        raise ProtocolError("No draft may accompany an incomplete check")
    elif (
        not isinstance(text, str) or len(text) > MAX_TEXT_CHARS or _utf8_size(text) > MAX_TEXT_BYTES
    ):
        raise ProtocolError("An accepted action needs the checked text of a complete check")
    return Response(PROTOCOL_VERSION, sdk_version, action, tuple(parsed), text)
