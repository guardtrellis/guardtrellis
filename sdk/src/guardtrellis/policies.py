"""Named hook policies shared by every arm: agent-default, secrets, privacy and audit.

Everything here is read from ``decision-table.json``, a byte-identical copy of
docs/spec/decision-table.json shipped inside the package (a test keeps the two equal). The
JSON is the source of truth; nothing in this module restates its tables.

The editor profiles of protocol v1 (privacy, secrets, audit, json and tool, as the VS Code
arm uses them) are scanner configurations, not decision-table policies; they live in
``guardtrellis.protocol``. The library's legacy-0.2 profile belongs to the detectors (WS1.1).
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from types import MappingProxyType
from typing import Any

__all__ = [
    "ACTIONS",
    "DEFAULT_POLICY",
    "DEGRADE",
    "EVENT_KINDS",
    "FINDING_CLASSES",
    "HostEvent",
    "Policy",
    "SEVERITY",
    "host_event",
    "host_events",
    "load_table",
    "policy",
    "policy_names",
]

TABLE_RESOURCE = "decision-table.json"
DEFAULT_POLICY = "agent-default"


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _read_table() -> str:
    # Next to this file when the package is on disk (a wheel, a checkout, the frozen
    # binary): importlib.resources alone costs a hook process several milliseconds of
    # imports. Anywhere else (a zip), through importlib.resources.
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), TABLE_RESOURCE)
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (NameError, OSError):
        from importlib import resources

        return resources.files("guardtrellis").joinpath(TABLE_RESOURCE).read_text(encoding="utf-8")


@cache
def load_table() -> Mapping[str, Any]:
    """The shipped decision table, read once and returned as read-only mappings and tuples."""
    table = json.loads(_read_table())
    if not isinstance(table, dict) or table.get("version") != 1:
        raise RuntimeError("Unsupported decision table")
    frozen: Mapping[str, Any] = _freeze(table)
    return frozen


ACTIONS: tuple[str, ...] = load_table()["actions"]
SEVERITY: Mapping[str, int] = load_table()["severity"]
DEGRADE: Mapping[str, tuple[str, ...]] = load_table()["degrade"]
FINDING_CLASSES: frozenset[str] = frozenset(load_table()["finding_classes"])
EVENT_KINDS: frozenset[str] = frozenset(load_table()["event_kinds"])


@dataclass(frozen=True)
class Policy:
    """One named policy: for each event kind, the action each finding class asks for."""

    name: str
    rows: Mapping[str, Mapping[str, str]]

    def wanted(self, kind: str, finding_class: str) -> str:
        """The action this policy wants, before it is fitted to a host.

        A class missing from the row does not apply to that event kind and is allowed. A
        class the decision table does not define is treated as a scan error (fail closed).
        """
        if kind not in self.rows:
            raise ValueError("Unknown event kind")
        if finding_class not in FINDING_CLASSES:
            finding_class = "scan_error"
        action: str = self.rows[kind].get(finding_class, "allow")
        return action


@dataclass(frozen=True)
class HostEvent:
    """What one host event is (its event kind) and which actions the host can carry out."""

    host: str
    event: str
    kind: str
    can: frozenset[str]
    block_via: str | None = None
    redact_via: str | None = None


def policy_names() -> tuple[str, ...]:
    return tuple(load_table()["policies"])


@cache
def policy(name: str) -> Policy:
    policies = load_table()["policies"]
    if not isinstance(name, str) or name not in policies:
        raise ValueError("Unknown policy")
    return Policy(name, policies[name])


@cache
def host_event(host: str, event: str) -> HostEvent:
    hosts = load_table()["host_events"]
    if not isinstance(host, str) or host not in hosts:
        raise ValueError("Unknown host")
    if not isinstance(event, str) or event not in hosts[host]:
        raise ValueError("Unknown host event")
    spec = hosts[host][event]
    return HostEvent(
        host,
        event,
        spec["kind"],
        frozenset(spec["can"]),
        spec.get("block_via"),
        spec.get("redact_via"),
    )


def host_events() -> tuple[HostEvent, ...]:
    """Every host event the decision table uses, in table order."""
    return tuple(
        host_event(host, event)
        for host, events in load_table()["host_events"].items()
        for event in events
    )
