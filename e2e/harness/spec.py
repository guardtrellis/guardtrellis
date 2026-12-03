"""The oracle: expected outcomes read from the protected spec files, never from SDK code.

- ``docs/spec/decision-table.json``: policies, event kinds, host events, what each host
  event can do, and how an action degrades when it cannot.
- ``docs/spec/decision-table.md``: the gaps the table leaves open ("What the table leaves
  unprotected"), parsed from its markdown table so a new row breaks the suite loudly.
- ``docs/spec/hosts/*.schema.json``: payload shapes (see ``payload_schema``).
- ``docs/spec/protocol-v1.schema.json``: the editor protocol.

The decision procedure below is written from decision-table.md's "How a decision is made",
independently of the engine: classify, look up, fit to the host, combine, fail closed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import cache
from typing import Any

from . import SPEC_DIR

TABLE_PATH = SPEC_DIR / "decision-table.json"
TABLE_DOC = SPEC_DIR / "decision-table.md"
HOOK_CLI_DOC = SPEC_DIR / "hook-cli.md"
CAPABILITIES_DOC = SPEC_DIR / "host-capabilities.md"
PROTOCOL_SCHEMA = SPEC_DIR / "protocol-v1.schema.json"

# Outcomes as the reports name them.
BLOCKED, REDACTED, WARNED, ALLOWED = "blocked", "redacted", "warned", "allowed"
OUTCOME_OF_ACTION = {"block": BLOCKED, "redact": REDACTED, "warn": WARNED, "log": ALLOWED, "allow": ALLOWED}
PROTECTING = frozenset({"block", "redact"})

# Readiness-score channels (scripts/readiness_score.py ENFORCEMENT_CHANNELS) by event kind.
# tool_error is not a scored channel; "file read after" on hosts without a read hook is a
# tool_output event whose tool is a read, and the scenario names that channel itself.
CHANNEL_OF_KIND = {
    "prompt": "prompt",
    "file_read_pre": "file_read",
    "file_read_content": "file_read",
    "tool_args": "tool_args",
    "tool_output": "tool_output",
    "tool_error": None,
}


@cache
def table() -> dict[str, Any]:
    return json.loads(TABLE_PATH.read_text(encoding="utf-8"))  # fs-ok: a spec document in the checkout


@cache
def protocol_schema() -> dict[str, Any]:
    return json.loads(PROTOCOL_SCHEMA.read_text(encoding="utf-8"))  # fs-ok: a spec document in the checkout


@cache
def host_schema(host: str) -> dict[str, Any]:
    return json.loads(
        (SPEC_DIR / "hosts" / f"{host}.schema.json").read_text(encoding="utf-8")
    )  # fs-ok: a spec document in the checkout


def payload_schema(host: str, event_key: str) -> dict[str, Any]:
    """The JSON Schema of one host event's stdin payload, resolvable on its own."""
    whole = host_schema(host)
    return {"$defs": whole["$defs"], "$ref": f"#/$defs/{event_key}"}


def hosts() -> tuple[str, ...]:
    return tuple(table()["host_events"])


def host_events(host: str) -> dict[str, dict[str, Any]]:
    return dict(table()["host_events"][host])


def policies() -> tuple[str, ...]:
    return tuple(table()["policies"])


def severity(action: str) -> int:
    return int(table()["severity"][action])


def kind_of(host: str, event_key: str) -> str:
    return str(table()["host_events"][host][event_key]["kind"])


def classes_for(policy: str, kind: str) -> tuple[str, ...]:
    """Finding classes that apply to an event kind (a class missing from a row does not)."""
    return tuple(table()["policies"][policy][kind])


def wanted_action(policy: str, kind: str, cls: str) -> str | None:
    return table()["policies"][policy][kind].get(cls)


def fit(wanted: str, can: list[str] | tuple[str, ...]) -> str:
    """Step 4: the wanted action if the host event can take it, else the first fallback it
    can; log when none can (every host event can log)."""
    if wanted in can:
        return wanted
    for fallback in table()["degrade"][wanted]:
        if fallback in can:
            return str(fallback)
    return "log"


@dataclass(frozen=True)
class Expectation:
    host: str
    event: str
    kind: str
    policy: str
    wanted: str  # most severe action the policy wants, before fitting to the host
    action: str  # what the host event can deliver, combined across classes
    per_class: dict[str, tuple[str, str]] = field(default_factory=dict)
    redact_via: str | None = None
    block_via: str | None = None

    @property
    def outcome(self) -> str:
        return OUTCOME_OF_ACTION[self.action]

    @property
    def protected(self) -> bool:
        """The host keeps the finding away from the model (blocked or redacted)."""
        return self.action in PROTECTING

    @property
    def gap(self) -> bool:
        """Protection was wanted but the host event cannot deliver it: a documented gap,
        asserted as such and never counted as a pass."""
        return self.wanted in PROTECTING and not self.protected


def expect(host: str, event_key: str, policy: str, classes: tuple[str, ...] | list[str]) -> Expectation:
    """Steps 3-5 of decision-table.md for the classes found in one event. Classes that do
    not apply to the event kind are skipped; no applicable class means allow."""
    info = table()["host_events"][host][event_key]
    kind = info["kind"]
    can = info["can"]
    redact_via = info.get("redact_via")
    per_class: dict[str, tuple[str, str]] = {}
    for cls in classes:
        wanted = wanted_action(policy, kind, cls)
        if wanted is None:
            continue
        fitted = fit(wanted, can)
        if wanted == "redact" and redact_via:
            # Codex PostToolUse: the redaction travels as a block whose reason is the
            # redacted output (decision-table.md, "What each action means").
            fitted = "redact"
        per_class[cls] = (wanted, fitted)
    wanted_max = max((w for w, _ in per_class.values()), key=severity, default="allow")
    action = max((f for _, f in per_class.values()), key=severity, default="allow")
    return Expectation(host, event_key, kind, policy, wanted_max, action, per_class, redact_via, info.get("block_via"))


# --- Documented gaps (decision-table.md, "What the table leaves unprotected") ------------


@dataclass(frozen=True)
class Gap:
    host: str  # decision-table host key
    text: str  # the "Gap" cell
    because: str
    events: tuple[str, ...]  # host event keys it concerns; empty when the event is unhooked
    # "unprotected": the host cannot protect the event; "unenforced": the host may not
    # enforce a block it is given; "limit": protection holds only under a stated condition
    # the emulator checks (an output shape, a path-only event); "failure": only when the
    # hook fails; "unhooked": no event at all.
    kind: str
    # Tools the row is about: "" for every tool, "builtin" for a host's own tools only (the
    # Claude Code shape row: host-capabilities.md says "MCP output is not schema-checked";
    # Cursor's "Shell and other non-MCP tool output is not redacted").
    tools: str = ""

    def covers(self, event_key: str, tool: str | None = None) -> bool:
        """The row names exactly this event (and, for a built-in-only row, a built-in tool)."""
        if event_key not in self.events:
            return False
        return not (self.tools == "builtin" and is_mcp_tool(tool))


def is_mcp_tool(tool: str | None) -> bool:
    """MCP tools as each host names them (``mcp__server__tool``; Cursor ``MCP:tool``)."""
    return bool(tool) and (str(tool).startswith("mcp__") or str(tool).startswith("MCP:"))


_HOST_NAMES = {
    "Claude Code": "claude-code",
    "Codex": "codex",
    "Copilot": "copilot",
    "Cursor": "cursor",
    "All hosts": "*",
}

# Every row of the markdown table must match exactly one rule, and every rule a row unless
# it is listed in PENDING_GAP_RULES (rows on a branch not merged here yet); test_oracle
# checks both, so a new or reworded gap breaks the suite instead of passing silently.
GAP_RULES: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("claude-code", "failed tool's error text", ("PostToolUseFailure",), "unprotected"),
    ("claude-code", "judged after it is read", ("PreToolUse:Read",), "limit"),
    ("claude-code", "does not match a built-in tool's output shape", ("PostToolUse",), "limit:builtin"),
    ("codex", "Hosted tools", (), "unhooked"),
    ("copilot", "Prompts are not checked", ("userPromptSubmitted",), "unprotected"),
    ("copilot", "failed tool's error text", (), "unhooked"),
    ("copilot", "hook timeout lets the tool call through", ("preToolUse",), "failure"),
    # postToolUse here is Cursor's own tools; MCP output (postToolUse:mcp) can be replaced.
    ("cursor", "non-MCP tool output is not redacted", ("afterShellExecution", "postToolUse"), "unprotected:builtin"),
    ("cursor", "failed tool's error text", (), "unhooked"),
    ("cursor", "denied file read may still happen", ("beforeReadFile",), "unenforced"),
    ("cursor", "edit hook config with Cursor's own edit tool", (), "unhooked"),
    ("*", "Text inside images is not scanned", (), "unhooked"),
)
# Rules whose rows may be absent from an older decision-table.md (none at present).
PENDING_GAP_RULES: frozenset[str] = frozenset()


def _markdown_rows(text: str, heading: str) -> list[list[str]]:
    """The body rows of the first table under ``heading``."""
    lines = text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip().lstrip("#").strip() == heading)
    except StopIteration:
        raise AssertionError(f"decision-table.md has no section {heading!r}") from None
    rows: list[list[str]] = []
    in_table = False
    for line in lines[start + 1 :]:
        if line.startswith("#"):
            break
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
                in_table = True
                continue
            if in_table:
                rows.append(cells)
        elif in_table:
            break
    return rows


@cache
def gap_rows() -> tuple[tuple[str, str, str], ...]:
    rows = _markdown_rows(
        TABLE_DOC.read_text(encoding="utf-8"), "What the table leaves unprotected"
    )  # fs-ok: a spec document in the checkout
    return tuple((_HOST_NAMES[r[0]], r[1], r[2]) for r in rows)


@cache
def gaps() -> tuple[Gap, ...]:
    found = []
    for host, text, because in gap_rows():
        rules = [rule for rule in GAP_RULES if rule[0] == host and rule[1] in text]
        if len(rules) != 1:
            raise AssertionError(f"gap row for {host} matches {len(rules)} rules: {text!r}")
        _, _, events, kind = rules[0]
        kind, _, tools = kind.partition(":")
        found.append(Gap(host, text, because, events, kind, tools))
    return tuple(found)


def gaps_for(host: str, event_key: str, tool: str | None = None) -> tuple[Gap, ...]:
    """Gap rows naming exactly this host event and, when the row is about built-in tools,
    this tool. Cursor's "Shell output is not redacted" is about postToolUse for its own
    tools, not postToolUse:mcp; Claude Code's shape row is not about MCP output."""
    return tuple(g for g in gaps() if g.host in (host, "*") and g.covers(event_key, tool))


# --- Hook failure semantics (host-capabilities.md, "What follows for the arms") ----------


@cache
def arms_table() -> dict[str, dict[str, str]]:
    """``{channel row: {host: cell}}`` from host-capabilities.md's summary table."""
    text = CAPABILITIES_DOC.read_text(encoding="utf-8")  # fs-ok: a spec document in the checkout
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "## What follows for the arms")
    header: list[str] | None = None
    result: dict[str, dict[str, str]] = {}
    for line in lines[start + 1 :]:
        if not line.startswith("|"):
            if header:
                break
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if header is None:
            header = cells
            continue
        if all(set(cell) <= set("-: ") for cell in cells):
            continue
        result[cells[0]] = {_HOST_NAMES[h]: c for h, c in zip(header[1:], cells[1:], strict=True)}
    return result


def hook_failure_blocks(host: str) -> str:
    """How a failed hook (crash, missing binary) ends on ``host``, from the summary table:
    ``"blocks"`` (Claude Code with onFailure, Cursor with failClosed), ``"proceeds"``
    (Codex), or ``"crash-denies"`` (Copilot: a crash denies, a timeout proceeds)."""
    cell = arms_table()["Hook failure"][host].lower()
    if cell.startswith("blocks"):
        return "blocks"
    if cell.startswith("crash denies"):
        return "crash-denies"
    if cell.startswith("proceeds"):
        return "proceeds"
    raise AssertionError(f"unrecognised hook-failure cell for {host}: {cell!r}")


_SECTIONS = {
    "claude-code": "## Claude Code",
    "codex": "## Codex",
    "copilot": "## GitHub Copilot",
    "cursor": "## Cursor",
}
# Event keys of decision-table.json, as the per-host tables of host-capabilities.md name them.
_ROW_NAMES = {
    ("claude-code", "PreToolUse:Read"): "`PreToolUse` on `Read`",
    ("claude-code", "PreToolUse"): "`PreToolUse` on `Bash`",
    ("cursor", "postToolUse:mcp"): "`postToolUse`",
}


@cache
def failure_cells() -> dict[tuple[str, str], str]:
    """``{(host, event key): "If the hook fails" cell}`` from each host's table in
    host-capabilities.md, with "As above" and "Same" resolved to the row above."""
    lines = CAPABILITIES_DOC.read_text(encoding="utf-8").splitlines()  # fs-ok: a spec document in the checkout
    cells: dict[tuple[str, str], str] = {}
    for host, heading in _SECTIONS.items():
        start = next(i for i, line in enumerate(lines) if line.startswith(heading))
        header: list[str] | None = None
        previous = ""
        rows: dict[str, str] = {}
        for line in lines[start + 1 :]:
            if line.startswith("## "):
                break
            if not line.startswith("|"):
                if header:
                    break
                continue
            row = [c.strip() for c in line.strip().strip("|").split("|")]
            if header is None:
                header = row
                continue
            if all(set(c) <= set("-: ") for c in row):
                continue
            cell = row[header.index("If the hook fails")]
            if cell.lower().startswith(("as above", "same")):
                cell = previous
            rows[row[0]] = cell
            previous = cell
        for event in table()["host_events"][host]:
            name = _ROW_NAMES.get((host, event), f"`{event.split(':')[0]}`")
            found = [cell for label, cell in rows.items() if label.startswith(name)]
            if found:
                cells[(host, event)] = found[0]
    return cells


def failure_cell(host: str, event_key: str) -> str:
    try:
        return failure_cells()[(host, event_key)]
    except KeyError:
        raise AssertionError(f"host-capabilities.md has no failure cell for {host} {event_key}") from None


# --- hook-cli.md numbers ---------------------------------------------------------------

# PIN (int-fix3, ed9c721): the integrator's text for hook-cli.md, which lands when int-fix3
# merges. When it does, read these from hook-cli.md as max_event_bytes() reads the size limit.
# - An event nested deeper than MAX_EVENT_DEPTH levels, the event itself counting as one
#   (brackets outside strings: JSON text inside a string is text), is not read: a scan_error
#   with the code event_too_deep.
# - An event over 16 MiB is not read: event_too_large. An event that is not JSON:
#   event_invalid_json.
# - Such an event gets the policy's scan_error action: blocking policies fail closed; audit
#   answers the host's warning for the event --event names (its plain allow where that event
#   cannot warn or none is named), exit 0. The code goes to stderr and the audit record.
MAX_EVENT_DEPTH = 200
SCAN_ERROR_CODES = {
    "too_deep": "event_too_deep",
    "too_large": "event_too_large",
    "invalid_json": "event_invalid_json",
}


def json_depth(text: bytes | str) -> int:
    """The nesting depth of JSON text as hook-cli.md counts it: ``[`` and ``{`` outside
    strings, the outermost value counting as one."""
    data = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else text
    depth = deepest = 0
    in_string = escaped = False
    for char in data:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    return deepest


@cache
def max_event_bytes() -> int:
    """'Events larger than 16 MiB are not read; that is a scan_error.'"""
    match = re.search(
        r"larger than (\d+) MiB are not read", HOOK_CLI_DOC.read_text(encoding="utf-8")
    )  # fs-ok: a spec document in the checkout
    assert match, "hook-cli.md no longer states the event size limit"
    return int(match.group(1)) * 1024 * 1024


@cache
def finding_cap() -> int:
    """The reporting cap: the protocol response's ``findings.maxItems``."""
    return int(protocol_schema()["$defs"]["response"]["properties"]["findings"]["maxItems"])
