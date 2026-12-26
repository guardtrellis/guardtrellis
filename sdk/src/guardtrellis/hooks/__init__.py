"""Host contracts: translate each agent host's hook event into a scan, and the decision back
into that host's response format. One module per host (``claude_code``, ``codex``,
``copilot``, ``cursor``); what each host lets a hook see and do is
docs/spec/host-capabilities.md, and the decision for each event comes from
``guardtrellis.engine`` (docs/spec/decision-table.json).

Every host module has the same surface:

- ``NAME`` and ``EVENTS`` (the host's event names);
- ``identify(payload, flag)``: the decision-table event key for a parsed event, or
  ``BadEvent`` when it cannot be told;
- ``hint(payload, flag)``: the best guess at that key for a malformed event, never raising;
- ``handle(ctx, payload)``: the host's response object and the ``Verdict``;
- ``fail_closed(event, message, payload)``: the host's block or deny response for an event
  that could not be decided (written with exit status 2);
- ``unchecked(event, verdict)``: the host's answer for an event that could not be read or
  parsed (a scan error) under a policy that does not block it (``audit``): its warning, or
  its plain allow where the event cannot warn or is not known.

Shared parts: ``_base`` (verdicts, extraction, redaction in the output's shape), ``_paths``
(sensitive-path rules), ``_selfprotect`` (an agent may not switch GuardTrellis off) and
``_shapes`` (replacement output in a built-in tool's shape).

Implemented by WS1.3 Hooks and CLI.
"""

from __future__ import annotations

import importlib
from types import ModuleType

__all__ = ["HOSTS", "contract"]

# Host name on the command line -> module.
HOSTS = {
    "claude-code": "claude_code",
    "codex": "codex",
    "copilot": "copilot",
    "cursor": "cursor",
}


def contract(host: str) -> ModuleType:
    """The host's contract module. ValueError for an unknown host."""
    if host not in HOSTS:
        raise ValueError("Unknown host")
    return importlib.import_module(f"{__name__}.{HOSTS[host]}")
