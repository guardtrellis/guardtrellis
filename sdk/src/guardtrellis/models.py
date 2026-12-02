"""Public, payload-safe result types. Explicit serialization may still expose text."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Action(StrEnum):
    ALLOW = "allow"
    WARN = "warn"
    REDACT = "redact"
    BLOCK = "block"
    ERROR = "error"


class Stage(StrEnum):
    INPUT = "input"
    OUTPUT = "output"
    RETRIEVAL = "retrieval"
    TOOL = "tool"


@dataclass(frozen=True)
class Finding:
    """Offsets are half-open Python character indices in the indicated text revision.

    Codes and scanner names must be static metadata, never matched text.
    The orchestrator supplies revision, scanner, and scanner_index.
    """

    code: str
    start: int | None = None
    end: int | None = None
    scanner: str = ""
    scanner_index: int = -1
    revision: int = 0


@dataclass(frozen=True)
class Edit:
    """A replacement in the current scanner's input, never a rehydration map."""

    start: int
    end: int
    replacement: str = field(default="[REDACTED]", repr=False)


@dataclass(frozen=True)
class Check:
    """A scanner decision; REDACT requires non-overlapping edits and findings."""

    action: Action = Action.ALLOW
    findings: tuple[Finding, ...] = ()
    edits: tuple[Edit, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class Trace:
    scanner: str
    scanner_index: int
    action: Action
    revision_before: int
    revision_after: int


class Rejected(RuntimeError):
    """Raised by require_text when a result has no deliverable content."""


@dataclass(frozen=True)
class Result:
    action: Action
    stage: Stage
    text: str | None = field(repr=False)
    findings: tuple[Finding, ...] = ()
    trace: tuple[Trace, ...] = ()

    @property
    def accepted(self) -> bool:
        return self.action in (Action.ALLOW, Action.WARN, Action.REDACT)

    def require_text(self) -> str:
        if not self.accepted or self.text is None:
            raise Rejected(f"GuardTrellis rejected content: {self.action.value}")
        return self.text

    def diagnostics(self) -> dict[str, Any]:
        """The supported metadata-only logging interface (unlike dataclasses.asdict)."""
        return {
            "action": self.action.value,
            "stage": self.stage.value,
            "findings": [
                {
                    "code": item.code,
                    "start": item.start,
                    "end": item.end,
                    "scanner": item.scanner,
                    "scanner_index": item.scanner_index,
                    "revision": item.revision,
                }
                for item in self.findings
            ],
            "trace": [
                {
                    "scanner": item.scanner,
                    "scanner_index": item.scanner_index,
                    "action": item.action.value,
                    "revision_before": item.revision_before,
                    "revision_after": item.revision_after,
                }
                for item in self.trace
            ],
        }


@dataclass(frozen=True)
class RunResult:
    action: Action
    input_result: Result
    output_result: Result | None

    @property
    def text(self) -> str | None:
        if self.output_result is None:
            return None
        return self.output_result.text

    @property
    def accepted(self) -> bool:
        return self.output_result is not None and self.output_result.accepted

    def require_text(self) -> str:
        if not self.accepted or self.text is None:
            raise Rejected(f"GuardTrellis rejected call: {self.action.value}")
        return self.text

    def diagnostics(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "input": self.input_result.diagnostics(),
            "output": self.output_result.diagnostics() if self.output_result else None,
        }


def combine_actions(*actions: Action) -> Action:
    priority = (Action.ALLOW, Action.WARN, Action.REDACT, Action.BLOCK, Action.ERROR)
    return max(actions, key=priority.index)


class DecisionAction(StrEnum):
    """The actions of docs/spec/decision-table.md. Severity is the table's, not this order."""

    ALLOW = "allow"
    LOG = "log"
    WARN = "warn"
    REDACT = "redact"
    BLOCK = "block"

    @property
    def severity(self) -> int:
        from . import policies

        return policies.SEVERITY[self.value]


@dataclass(frozen=True)
class Decision:
    """What the engine decided for one piece of text on one event.

    ``action`` is fitted to what the host event can do; ``wanted`` is the policy's action
    before that. ``findings`` lists, in order, findings whose policy action is not allow:
    at most MAX_FINDINGS, then an ``over_cap`` marker if more exist. Offsets are Python
    character indices into the original text. ``classes`` counts every such finding by
    class, listed or not.

    ``text`` is what may be delivered: the original for allow, log and warn, the masked text
    for redact, None for block. ``masked`` is the text with every finding that asked for
    redact or block masked, or None when the scan could not complete; a host that carries a
    redaction as a block (``redact_via``) sends it as the reason. Neither is in repr or in
    ``diagnostics()``. ``excluded`` names the config layer whose path exclude covered this
    file read (WS1.6), so it was not scanned for every class.
    """

    action: DecisionAction
    wanted: DecisionAction
    policy: str
    kind: str
    findings: tuple[Finding, ...] = ()
    classes: tuple[tuple[str, int], ...] = ()
    text: str | None = field(default=None, repr=False)
    masked: str | None = field(default=None, repr=False)
    host: str | None = None
    event: str | None = None
    excluded: str | None = None

    def counts(self) -> dict[str, int]:
        """Finding codes and how often each is listed, for reasons and audit lines."""
        totals: dict[str, int] = {}
        for item in self.findings:
            totals[item.code] = totals.get(item.code, 0) + 1
        return totals

    def diagnostics(self) -> dict[str, Any]:
        """Codes and counts only: no text, lengths or positions."""
        return {
            "action": self.action.value,
            "wanted": self.wanted.value,
            "policy": self.policy,
            "kind": self.kind,
            "host": self.host,
            "event": self.event,
            "excluded": self.excluded,
            "classes": dict(self.classes),
            "codes": self.counts(),
        }
