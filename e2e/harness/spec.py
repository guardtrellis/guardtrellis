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
    # hook fails; "unhooked": no event at all; "self-protection": a command self-protection
    # lets through (no channel's protection rests on it).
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
    ("claude-code", "adds to a prompt by itself", (), "unhooked"),
    ("claude-code", "does not match a built-in tool's output shape", ("PostToolUse",), "limit:builtin"),
    ("codex", "direct MCP app calls", (), "unhooked"),
    ("copilot", "failed tool's error text", (), "unhooked"),
    (
        "copilot",
        "stops the shell that runs the hook",
        ("userPromptTransformed", "preToolUse"),
        "failure",
    ),
    ("copilot", "in the background, reaches the model unchecked", (), "unhooked"),
    # postToolUse here is Cursor's own tools; MCP output (postToolUse:mcp) can be replaced.
    ("cursor", "non-MCP tool output is not redacted", ("afterShellExecution", "postToolUse"), "unprotected:builtin"),
    ("cursor", "failed tool's error text", (), "unhooked"),
    ("cursor", "Content-only denials can fail", ("beforeReadFile",), "unenforced"),
    ("cursor", "edit hook config with Cursor's own edit tool", (), "unhooked"),
    ("*", "can still be shown by a script or interpreter", (), "unhooked"),
    ("*", "Text inside images is not scanned", (), "unhooked"),
    # Self-protection, not a channel: it excuses no matrix scenario. test_self_protection's
    # git scenarios use it for the commands hook-cli.md allows and leaves to doctor.
    ("*", "host config can be reverted by a branch or commit switch", (), "self-protection"),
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
    ("claude-code", "UserPromptSubmit:file"): "`UserPromptSubmit` with an `@file`",
    ("claude-code", "PreToolUse:Read"): "`PreToolUse` on `Read`",
    ("claude-code", "PreToolUse"): "`PreToolUse` on `Bash`",
    ("copilot", "preToolUse:view"): "`preToolUse` on `view`",
    ("cursor", "preToolUse"): "`preToolUse` on `Read`",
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


def failure_blocks(host: str, event_key: str) -> bool:
    """Whether a hook that cannot run (missing, not executable) ends this event blocked, from
    its own "If the hook fails" cell, read with the summary row:

    - "Proceeds, unless the handler sets `onFailure: "block"`" (Claude Code before an action,
      Codex on every event) or "Proceeds unless `failClosed: true`" (Cursor): blocked when the
      summary row says the arm's entries block that way ("Blocks with onFailure",
      "Blocks with failClosed"); the emulator then also needs the installed entry to set it.
    - "A crash or non-zero exit denies the call" (Copilot ``preToolUse``): blocked.
    - Anything else ("Proceeds", "Exit 2 only shows stderr to the model, since the tool
      already ran", "—"): not blocked, a documented gap citing the cell."""
    cell = failure_cell(host, event_key).lower()
    if cell.startswith(("proceeds, unless the handler sets", "proceeds unless")):
        return hook_failure_blocks(host) == "blocks"
    return cell.startswith("a crash or non-zero exit denies")


# --- hook-cli.md numbers ---------------------------------------------------------------


@cache
def _hook_cli_text() -> str:
    """hook-cli.md with every run of white space made one space, so a phrase can be found
    whatever the line breaks."""
    return re.sub(r"\s+", " ", HOOK_CLI_DOC.read_text(encoding="utf-8"))  # fs-ok: a spec document in the checkout


def _phrase(pattern: str, what: str) -> tuple[str, ...]:
    match = re.search(pattern, _hook_cli_text())
    assert match, f"hook-cli.md no longer states {what}"
    return match.groups()


@cache
def max_event_depth() -> int:
    """'... nests objects and arrays more than 200 levels deep with the event itself counting
    as one (`event_too_deep`), is not parsed.' Brackets outside strings: JSON text inside a
    string is text."""
    return int(_phrase(r"more than (\d+) levels deep with the event itself counting as one", "the depth limit")[0])


@cache
def scan_error_codes() -> dict[str, str]:
    """The scan_error code of each event hook-cli.md's "Events it cannot scan" names, and of
    the deadline and an internal error ("Deadline and internal errors"). Each goes to stderr
    and the audit record; the policy's scan_error action decides the answer (audit warns, or
    plain allow where the event cannot warn, and exits 0; every other policy fails closed)."""
    return {
        "too_large": _phrase(r"An event over \d+ MiB is not read \(`(\w+)`\)", "the too-large code")[0],
        "invalid_json": _phrase(r"not valid JSON \(`(\w+)`\)", "the invalid-JSON code")[0],
        "too_deep": _phrase(r"counting as one \(`(\w+)`\)", "the too-deep code")[0],
        "bad_shape": _phrase(r"contradicting `--event`\) is `(\w+)`", "the bad-shape code")[0],
        "unknown": _phrase(r"an event the hooks do not handle is `(\w+)`", "the unknown-event code")[0],
        "deadline": _phrase(r"the code `(\w+)` goes to stderr and the audit log", "the deadline code")[0],
        "internal": _phrase(r"An internal error is a scan error with the code `(\w+)`", "the internal-error code")[0],
    }


@cache
def audit_lock() -> tuple[float, str]:
    """'The hook waits at most 50 ms for the audit log's lock; past that the answer goes out
    without the record and `lock_timeout` goes to stderr.' (seconds, the stderr code)"""
    ms, code = _phrase(
        r"waits at most (\d+) ms for the audit log's lock; past that the answer goes out without the record"
        r" and `(\w+)` goes to stderr",
        "the audit lock wait",
    )
    return int(ms) / 1000, code


def audit_before_answer() -> bool:
    """'The audit record is written before the answer, so a host that kills the hook after
    reading the answer does not lose it.'"""
    return "The audit record is written before the answer" in _hook_cli_text()


def unsupported_protocol_says() -> tuple[str, ...]:
    """What a binary that does not speak the requested protocol must say (hook-cli.md,
    Protocol): which protocol it speaks, that a version speaking the requested one must be
    installed, and that `guardtrellis install <host>` rewrites the hook. Returned as the
    phrases the suite looks for, each checked to be in the spec."""
    _phrase(r"(cannot decide) \(see Exit codes\), under every policy including `audit`", "the protocol rule")
    _phrase(r"(`guardtrellis install <host>`) rewrites the hook for the running version", "the protocol fix")
    return ("protocol", "guardtrellis install {host}")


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
    """'An event over 16 MiB is not read (`event_too_large`).'"""
    return int(_phrase(r"An event over (\d+) MiB is not read", "the event size limit")[0]) * 1024 * 1024


@cache
def finding_cap() -> int:
    """The reporting cap: the protocol response's ``findings.maxItems``."""
    return int(protocol_schema()["$defs"]["response"]["properties"]["findings"]["maxItems"])


# --- The editor protocol (hook-cli.md "check --protocol 1", protocol-v1.schema.json) -------


def _request_property(name: str) -> dict[str, Any]:
    return dict(protocol_schema()["$defs"]["request"]["properties"][name])


@cache
def protocol_kinds() -> dict[str, str]:
    """``{stage: event kind}`` and ``{"automatic": kind}`` from the schema's descriptions:
    a draft (stage input) is judged like tool output; output, retrieval and tool, and every
    automatic check, as a file read's content."""
    stage = re.sub(r"\s+", " ", _request_property("stage")["description"])
    automatic = re.sub(r"\s+", " ", _request_property("automatic")["description"])
    draft = re.search(r"judged like tool output \(event kind (\w+)\)", stage)
    others = re.search(r"output, retrieval and tool: decided as a file read's content \((\w+)\)", stage)
    assert draft and others, "protocol-v1.schema.json no longer says how each stage is decided"
    assert "always decided as a file read's content" in automatic, "the automatic flag's kind is no longer stated"
    kinds = {"input": draft.group(1), "automatic": others.group(1)}
    kinds.update({s: others.group(1) for s in ("output", "retrieval", "tool")})
    assert set(kinds) - {"automatic"} == set(_request_property("stage")["enum"]), "a stage the oracle cannot place"
    return kinds


@cache
def protocol_policies() -> dict[str, str]:
    """``{profile: decision-table policy}``: privacy, secrets and audit as named; json and
    tool are secrets plus their validation."""
    text = re.sub(r"\s+", " ", _request_property("profile")["description"])
    named = re.search(
        r"The decision-table policy: (\w+), (\w+) and (\w+) as named; (\w+) and (\w+) are (\w+) plus", text
    )
    assert named, "protocol-v1.schema.json no longer says which policy each profile is"
    *same, json_profile, tool_profile, base = named.groups()
    found = {p: p for p in same} | {json_profile: base, tool_profile: base}
    assert set(found) == set(_request_property("profile")["enum"]), "a profile the oracle cannot place"
    assert set(found.values()) <= set(policies())
    return found


def protocol_expect(stage: str, profile: str, classes: tuple[str, ...] | list[str], *, automatic: bool = False) -> str:
    """The response action for a check: the engine decides as the hooks do, for the stage's
    event kind and the profile's policy; the editor takes the most severe action wanted (the
    protocol has no host to fit to). No class that applies means allow."""
    kind = protocol_kinds()["automatic" if automatic else stage]
    policy = protocol_policies()[profile]
    wanted = [wanted_action(policy, kind, cls) for cls in classes]
    action = max((w for w in wanted if w), key=severity, default="allow")
    return "allow" if action == "log" else action


@cache
def protocol_text_limit() -> tuple[int, int, int, str]:
    """(text characters at most, text UTF-8 bytes at most, request bytes at most, the code
    past either text limit) from hook-cli.md's check section; past them the answer is
    error, never with the text."""
    chars, size, request, code = _phrase(
        r"The text is at most ([\d,]+) characters and ([\d,]+) UTF-8 bytes \(a request is at most ([\d,]+)"
        r" bytes\); past either text limit the answer is `error` with `(\w+)`",
        "the protocol's text limits",
    )
    return (*(int(number.replace(",", "")) for number in (chars, size, request)), code)
