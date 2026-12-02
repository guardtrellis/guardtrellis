"""The audit record: an allowlist of fields, each value from a fixed vocabulary.

Nothing a caller passes reaches a line as it was given. Host, event, kind, policy, action and
outcome must each be a known name, finding codes must be in the detector catalogue, and
everything else becomes ``unknown`` (or ``unknown_code``). The record never carries text,
positions, lengths, paths, prompts, tool arguments or outputs.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .. import policies
from ..models import Decision

SCHEMA_VERSION = 1
# The allowlist: serialisation reads these fields and nothing else, in this order. A test
# keeps it equal to the dataclass's fields and to a literal key set.
FIELDS: tuple[str, ...] = (
    "schema",
    "time",
    "sdk_version",
    "host",
    "event",
    "kind",
    "policy",
    "action",
    "codes",
    "duration_ms",
    "outcome",
)
# One os.write per record, so one line, newline included, is always shorter than this.
MAX_LINE_BYTES = 4096
UNKNOWN = "unknown"
UNKNOWN_CODE = "unknown_code"
# Stands in for codes left off a line that would not fit; its count is the number of
# findings they had, so a line's counts still add up to its findings.
TRUNCATED = "audit_truncated"
# What happened to the event, beyond the action. A fixed list: a value outside it is unknown.
OUTCOMES: frozenset[str] = frozenset(
    {
        "ok",  # decided and answered
        "scan_error",  # decided, but the engine could not check everything (fails closed)
        "timeout",  # ran out of time and failed closed
        "error",  # an internal error; failed closed
        "bad_event",  # the event could not be read or parsed
        "too_large",  # the event was over the size limit and was not read
        "unknown_host",
        "unknown_event",
        "unknown_policy",
        "unsupported_protocol",
        "interrupted",
    }
)

_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.:+-]{0,63}")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,39}")
MAX_COUNT = 2**31 - 1
MAX_DURATION_MS = 1e9


@dataclass(frozen=True)
class AuditRecord:
    """One line of the audit log. Every field is checked on construction, so a record read
    back from a file is held to the same shape as one written."""

    schema: int
    time: str
    sdk_version: str
    host: str
    event: str
    kind: str
    policy: str
    action: str
    codes: tuple[tuple[str, int], ...]
    duration_ms: float
    outcome: str

    def __post_init__(self) -> None:
        if type(self.schema) is not int or self.schema != SCHEMA_VERSION:
            raise ValueError("Invalid audit record: schema")
        if not _matches(_TIME, self.time):
            raise ValueError("Invalid audit record: time")
        if not _matches(_VERSION, self.sdk_version) and self.sdk_version != UNKNOWN:
            raise ValueError("Invalid audit record: sdk_version")
        for name in ("host", "event", "kind", "policy", "action", "outcome"):
            if not _matches(_NAME, getattr(self, name)):
                raise ValueError(f"Invalid audit record: {name}")
        if not isinstance(self.codes, tuple):
            raise ValueError("Invalid audit record: codes")
        for item in self.codes:
            if not (isinstance(item, tuple) and len(item) == 2 and _matches(_CODE, item[0])):
                raise ValueError("Invalid audit record: codes")
            if type(item[1]) is not int or not 0 < item[1] <= MAX_COUNT:
                raise ValueError("Invalid audit record: codes")
        if type(self.duration_ms) is not float or not (
            self.duration_ms == -1.0 or 0.0 <= self.duration_ms <= MAX_DURATION_MS
        ):
            raise ValueError("Invalid audit record: duration_ms")

    def to_dict(self) -> dict[str, Any]:
        """The fields named by FIELDS, as JSON values."""
        out: dict[str, Any] = {}
        for name in FIELDS:
            value = getattr(self, name)
            out[name] = dict(value) if name == "codes" else value
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditRecord:
        """A record from one parsed line; ValueError unless it has exactly the fields."""
        if set(data) != set(FIELDS):
            raise ValueError("Invalid audit record: fields")
        codes = data["codes"]
        if not isinstance(codes, dict):
            raise ValueError("Invalid audit record: codes")
        duration = data["duration_ms"]
        if type(duration) is int:
            duration = float(duration)
        values = {name: data[name] for name in FIELDS}
        values["codes"] = tuple(codes.items())
        values["duration_ms"] = duration
        return cls(**values)


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def encode(record: AuditRecord) -> bytes:
    """One line: compact ASCII JSON and a newline."""
    text = json.dumps(record.to_dict(), ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return (text + "\n").encode("ascii")


def _now() -> datetime:
    return datetime.now(UTC)


def format_time(moment: datetime) -> str:
    """UTC, to the millisecond: 2026-12-02T14:30:00.123Z."""
    utc = moment.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def _pick(value: object, allowed: Collection[str]) -> str:
    """The allowed name equal to ``value`` (as a plain str), or unknown."""
    if isinstance(value, str):
        for name in allowed:
            if name == value:
                return str(name)
    return UNKNOWN


def _engine_knows(code: str) -> bool:
    """The engine's own check: its codes and the detector catalogue. The only call into an
    engine private; the integrator swaps it for the public engine.known_code()."""
    from .. import engine

    return engine._known_code(code)


def _known_code(code: str) -> bool:
    """Whether ``code`` is a finding code the engine can report, the over-cap markers
    included."""
    from ..guard import FINDING_LIMIT_EXCEEDED, OVER_CAP

    return code in (OVER_CAP, FINDING_LIMIT_EXCEEDED) or _engine_knows(code)


def _counts(decision: Decision) -> dict[str, int]:
    counts: dict[str, int] = {}
    for code, count in decision.counts().items():
        # Exactly str: a subclass could claim equality with any catalogue code while
        # carrying other text, and the text, not the claim, is what would be written.
        if not (type(code) is str and _CODE.fullmatch(code) and _known_code(code)):
            code = UNKNOWN_CODE
        if type(count) is not int or count < 1:
            count = 1
        counts[code] = min(counts.get(code, 0) + count, MAX_COUNT)
    return counts


def _duration(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return -1.0
    number = float(value)
    if not math.isfinite(number) or number < 0:
        return -1.0
    return round(min(number, MAX_DURATION_MS), 1)


def _sdk_version() -> str:
    import guardtrellis

    version = getattr(guardtrellis, "__version__", None)
    return str(version) if _matches(_VERSION, version) else UNKNOWN


def build(
    decision: Decision | None,
    *,
    host: object,
    event: object,
    policy: object,
    duration_ms: object,
    outcome: object,
    action: object,
    limit: int = MAX_LINE_BYTES - 1,
) -> tuple[AuditRecord, bytes]:
    """The record for one event and its line, at most ``limit`` bytes long."""
    host_events: Mapping[str, Mapping[str, Any]] = policies.load_table()["host_events"]
    host_name = _pick(host, host_events)
    events = host_events.get(host_name, {})
    event_name = _pick(event, events)
    if decision is not None:
        kind = _pick(decision.kind, policies.EVENT_KINDS)
    elif event_name != UNKNOWN:
        kind = _pick(events[event_name]["kind"], policies.EVENT_KINDS)
    else:
        kind = UNKNOWN
    if action is not None:
        action_name = _pick(action, policies.ACTIONS)
    elif decision is not None:
        action_name = _pick(decision.action, policies.ACTIONS)
    else:
        action_name = UNKNOWN
    outcome_name = _pick(outcome, OUTCOMES)
    codes = sorted(_counts(decision).items()) if decision is not None else []
    if outcome_name == "ok" and decision is not None:
        if any(name == "scan_error" for name, _ in decision.classes):
            outcome_name = "scan_error"
    moment = format_time(_now())
    version = _sdk_version()
    policy_name = _pick(policy, policies.policy_names())
    duration = _duration(duration_ms)

    def make(items: list[tuple[str, int]]) -> AuditRecord:
        return AuditRecord(
            schema=SCHEMA_VERSION,
            time=moment,
            sdk_version=version,
            host=host_name,
            event=event_name,
            kind=kind,
            policy=policy_name,
            action=action_name,
            codes=tuple(items),
            duration_ms=duration,
            outcome=outcome_name,
        )

    record = make(codes)
    line = encode(record)
    kept = list(codes)
    while len(line) > limit:
        if not kept:
            raise ValueError("An audit record does not fit on one line")
        kept.pop()
        dropped = sum(count for _, count in codes[len(kept) :])
        record = make([*kept, (TRUNCATED, min(dropped, MAX_COUNT))])
        line = encode(record)
    return record, line
