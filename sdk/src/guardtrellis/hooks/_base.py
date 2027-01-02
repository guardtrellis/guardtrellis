"""What every host contract shares: the event context, verdicts, text extraction, tool output
redaction that keeps the output's shape, and the wording of reasons.

Decisions come from ``guardtrellis.engine`` through ``Context.decide`` and
``Context.resolve``; nothing here restates the decision table. Reasons and notices name
finding codes and counts only, never matched text, lengths or positions.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..models import Decision

__all__ = [
    "BadEvent",
    "Context",
    "Verdict",
    "check_output",
    "check_path",
    "check_self",
    "check_text",
    "combine",
    "flatten",
    "notice",
    "reason",
    "require",
]

# The decision table's severity order (docs/spec/decision-table.json, "severity").
_SEVERITY = {"allow": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}
# Actions that let the text through unchanged.
_PASS = ("allow", "log", "warn")


class BadEvent(Exception):
    """The event cannot be decided: ``outcome`` is the audit outcome (``bad_event``,
    ``unknown_event``). Carries no payload text."""

    def __init__(self, outcome: str = "bad_event"):
        super().__init__(outcome)
        self.outcome = outcome


@dataclass(frozen=True)
class Context:
    """One hook event: the host, its decision-table event key, the policy in force and the
    engine calls bound to the effective config."""

    host: str
    event: str
    policy: str
    decide_text: Callable[..., Decision]
    resolve_classes: Callable[..., str]
    cwd: str | None = None
    project_root: str | None = None
    redact_via: str | None = None
    protected: tuple[str, ...] = ()

    def decide(self, text: str, *, file_path: str | None = None) -> Decision:
        return self.decide_text(text, host=self.host, event=self.event, file_path=file_path)

    def resolve(self, classes: Sequence[str], *, event: str | None = None) -> str:
        return str(self.resolve_classes(classes, host=self.host, event=event or self.event))


@dataclass(frozen=True)
class Verdict:
    """What GuardTrellis does with one event: the fitted ``action`` and the policy's
    ``wanted`` one, finding codes with counts, the engine decision for the audit log (None
    for path and self-protection rules), and for tool output the value the model should
    see instead (``replacement``, when ``replaced``): the output with findings masked
    (``redacted``), or a notice in its shape."""

    action: str
    wanted: str
    codes: tuple[tuple[str, int], ...] = ()
    decision: Decision | None = field(default=None, repr=False)
    rule: str = "scan"
    classes: tuple[tuple[str, int], ...] = ()
    replacement: Any = field(default=None, repr=False)
    replaced: bool = False
    redacted: bool = False

    @property
    def blocked(self) -> bool:
        return self.action == "block"

    def counts(self) -> dict[str, int]:
        return dict(self.codes)


ALLOW = Verdict("allow", "allow")


def _from_decision(decision: Decision) -> Verdict:
    return Verdict(
        decision.action.value,
        decision.wanted.value,
        tuple(sorted(decision.counts().items())),
        decision,
        classes=tuple(decision.classes),
    )


def combine(*verdicts: Verdict) -> Verdict:
    """The most severe verdict, with every verdict's codes added up (decision-table step 5).
    The audit decision is the most severe one's."""
    present = [item for item in verdicts if item is not None]
    if not present:
        return ALLOW
    worst = max(present, key=lambda item: _SEVERITY[item.action])
    wanted = max((item.wanted for item in present), key=lambda action: _SEVERITY[action])
    return replace(
        worst,
        wanted=wanted,
        codes=_add(item.codes for item in present),
        classes=_add(item.classes for item in present),
    )


def _add(groups: Iterator[tuple[tuple[str, int], ...]]) -> tuple[tuple[str, int], ...]:
    totals: dict[str, int] = {}
    for group in groups:
        for name, count in group:
            totals[name] = totals.get(name, 0) + count
    return tuple(sorted(totals.items()))


# --- Payload access ---------------------------------------------------------------------


def require(payload: Mapping[str, Any], key: str, kind: type | tuple[type, ...]) -> Any:
    """``payload[key]`` when it has the right JSON type; otherwise the event is malformed."""
    value = payload.get(key)
    if isinstance(value, bool) and bool not in (kind if isinstance(kind, tuple) else (kind,)):
        raise BadEvent()
    if not isinstance(value, kind):
        raise BadEvent()
    return value


def parse_json_text(value: str) -> Any:
    """A JSON string's value when it holds a JSON object or array, else the string itself
    (hosts pass some tool arguments and outputs as JSON text). Text that is not JSON
    GuardTrellis will read (too deep, ``NaN``) stays text, and is scanned as text."""
    from . import _json

    stripped = value.strip()
    if stripped[:1] in ("{", "["):
        try:
            return _json.loads(stripped)
        except _json.JSONError:
            return value
    return value


# --- Text extraction ---------------------------------------------------------------------


def _scalar(value: Any) -> str | None:
    from ._json import Number

    if isinstance(value, str):
        return value
    if isinstance(value, Number):
        return value.text
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float):
        return json.dumps(value)
    return None


def flatten(value: Any) -> str:
    """Every key and scalar of a JSON value as ``key: value`` lines, so detectors that need
    a keyword before a value (``api_key: ...``) still see one. Iterative: no depth limit."""
    lines: list[str] = []
    stack: list[tuple[str | None, Any]] = [(None, value)]
    while stack:
        key, item = stack.pop()
        text = _scalar(item)
        if text is not None:
            lines.append(text if key is None else f"{key}: {text}")
        elif isinstance(item, Mapping):
            if key is not None:
                lines.append(f"{key}:")
            stack.extend(reversed([(str(name), child) for name, child in item.items()]))
        elif isinstance(item, list):
            if key is not None:
                lines.append(f"{key}:")
            stack.extend(reversed([(None, child) for child in item]))
        elif key is not None:
            lines.append(f"{key}:")
    return "\n".join(lines)


Path = tuple[Any, ...]


@dataclass(frozen=True)
class _Leaf:
    path: Path
    key: str | None
    text: str
    number: bool = False

    @property
    def scanned(self) -> str:
        return self.text if self.key is None else f"{self.key}: {self.text}"


_SIGNATURES = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a")
_BASE64 = re.compile(r"[A-Za-z0-9+/=\r\n]+")


def _image_bytes(value: object) -> bool:
    """Whether ``value`` is base64 of an image (PNG, JPEG, GIF or WebP by its signature)."""
    import base64
    import binascii

    if not isinstance(value, str) or len(value) < 16:
        return False
    try:
        head = base64.b64decode(value[:64], validate=False)
    except (binascii.Error, ValueError):
        return False
    is_image = head.startswith(_SIGNATURES) or (head[:4] == b"RIFF" and head[8:12] == b"WEBP")
    return is_image and _BASE64.fullmatch(value) is not None


def _pixels(value: Any) -> set[tuple[int, str]]:
    """(container id, key) of every image's pixel data: a block with ``type: "image"`` whose
    ``source`` (``media_type``), ``file`` (``type``) or own ``mimeType`` says ``image/*``,
    and whose data really are image bytes. Recognised by structure, never by key name
    alone; text detectors cannot read pixels."""
    found: set[tuple[int, str]] = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
            continue
        if not isinstance(item, Mapping):
            continue
        stack.extend(item.values())
        if item.get("type") != "image":
            continue
        places: list[tuple[Any, str, Any]] = [
            (item.get("source"), "data", "media_type"),
            (item.get("file"), "base64", "type"),
            (item, "data", "mimeType"),
            (item, "data", "media_type"),
        ]
        for holder, key, kind_key in places:
            if not isinstance(holder, Mapping):
                continue
            kind = holder.get(kind_key)
            if (
                isinstance(kind, str)
                and kind.startswith("image/")
                and _image_bytes(holder.get(key))
            ):
                found.add((id(holder), key))
    return found


def _walk(value: Any) -> tuple[list[_Leaf], list[str], set[str]]:
    """String and number leaves (with the key that holds each), the keys not scanned with a
    leaf (of nested containers, of null, true and false, of an image's pixels), and every
    key. Each key is scanned once: with its leaf ("key: value") or on its own."""
    leaves: list[_Leaf] = []
    keys: list[str] = []
    every: set[str] = set()
    pixels = _pixels(value)
    stack: list[tuple[Path, str | None, Any, Mapping[str, Any] | None]] = [((), None, value, None)]
    while stack:
        path, key, item, parent = stack.pop()
        if isinstance(item, str):
            if parent is not None and key is not None and (id(parent), key) in pixels:
                keys.append(key)
                continue  # An image's pixels: nothing a text detector can read.
            # Every other string, whatever its key: decoding base64 is the detectors' job.
            leaves.append(_Leaf(path, key, item))
        elif isinstance(item, Mapping):
            if key is not None:
                keys.append(key)
            every.update(str(name) for name in item)
            stack.extend(
                reversed([((*path, name), str(name), child, item) for name, child in item.items()])
            )
        elif isinstance(item, list):
            if key is not None:
                keys.append(key)
            stack.extend(
                reversed([((*path, index), None, child, None) for index, child in enumerate(item)])
            )
        else:
            text = _scalar(item)
            if text is not None:
                leaves.append(_Leaf(path, key, text, number=True))
            elif key is not None:
                keys.append(key)  # null, true or false: the key is all there is to scan
    return leaves, keys, every


def _put(value: Any, path: Path, new: str) -> Any:
    if not path:
        return new
    head, rest = path[0], path[1:]
    if isinstance(value, Mapping):
        copy = dict(value)
        copy[head] = _put(value[head], rest, new)
        return copy
    items = list(value)
    items[head] = _put(items[head], rest, new)
    return items


# --- Checks ------------------------------------------------------------------------------


# A patch: Codex's apply_patch envelope (anywhere: flattened arguments put "command: "
# before it), or a unified diff's header or hunk at the start of a line.
_PATCH = re.compile(r"\*\*\* Begin Patch|^diff --git |^@@ ", re.MULTILINE)


def added_lines(text: str) -> str | None:
    """The lines a patch adds, without their "+", or None when ``text`` is no patch.

    With the marker in place, a base64 block wrapped over added lines reads as different
    base64 (the "+" is a base64 character too, and makes each line one longer), so the
    secret inside it went unseen (e2e E5)."""
    if not _PATCH.search(text):
        return None
    lines = [
        line[1:]
        for line in text.splitlines()
        if line.startswith("+") and not line.startswith("+++ ")
    ]
    return "\n".join(lines) if lines else None


def check_text(ctx: Context, text: str, *, file_path: str | None = None) -> Verdict:
    """One piece of text (a prompt, tool arguments, file content or error text). A patch is
    also read as the text it adds; the more severe of the two decisions counts, and the
    other one's codes and wanted action are merged into it (``_merged``)."""
    first = ctx.decide(text, file_path=file_path)
    added = added_lines(text)
    if added is None:
        return _from_decision(first)
    second = ctx.decide(added, file_path=file_path)
    if _SEVERITY[second.action.value] > _SEVERITY[first.action.value]:
        return _from_decision(_merged(second, first))
    return _from_decision(_merged(first, second))


def _merged(worst: Decision, other: Decision) -> Decision:
    """``worst`` (its action, text and masked text) with what ``other`` found too: the
    more severe wanted action, and per code and class the larger of the two counts, so a
    finding both passes saw is counted once and none is lost from the verdict or the audit
    record (int-fix 1 review, N9). Only codes, counts and classes are merged; nothing reads
    the extra findings' offsets."""
    have = worst.counts()
    seen: dict[str, int] = {}
    extra = []
    for item in other.findings:
        seen[item.code] = seen.get(item.code, 0) + 1
        if seen[item.code] > have.get(item.code, 0):
            extra.append(item)
    classes = dict(worst.classes)
    for name, count in other.classes:
        classes[name] = max(classes.get(name, 0), count)
    wanted = max((worst.wanted, other.wanted), key=lambda action: _SEVERITY[action.value])
    if not extra and wanted is worst.wanted and classes == dict(worst.classes):
        return worst
    return replace(
        worst,
        wanted=wanted,
        findings=(*worst.findings, *extra),
        classes=tuple(sorted(classes.items())),
    )


def _redacted(ctx: Context, decision: Decision) -> str | None:
    """The text with findings masked, when the decision redacts natively or, where the host
    carries a redaction as a block (``redact_via``), wanted a redaction; else None."""
    if decision.action.value == "redact":
        return decision.text
    if (
        decision.action.value == "block"
        and decision.wanted.value == "redact"
        and ctx.redact_via == "block_with_reason"
    ):
        return decision.masked
    return None


def check_output(
    ctx: Context,
    value: Any,
    *,
    tool_name: str | None = None,
    file_path: str | None = None,
) -> Verdict:
    """Tool output of any JSON shape. Every key and leaf is scanned. Redaction masks
    findings inside each string leaf and each key, so types and list lengths stay as they
    were, and keys too unless one holds a finding; a host that checks the shape (Claude
    Code's ``updatedToolOutput``) accepts it. A finding the leaves and keys cannot account
    for (across them, or in a number), or a scan that could not complete, blocks: the
    output is withheld, replaced by a notice in the same shape that carries nothing of the
    original (``_shapes.blocked``)."""
    from . import _shapes

    leaves, keys, every = _walk(value)
    whole = "\n".join([*(leaf.scanned for leaf in leaves), *keys])
    first = ctx.decide(whole, file_path=file_path)
    verdict = _from_decision(first)
    if first.action.value in _PASS:
        return verdict
    blocked = replace(
        verdict,
        action="block",
        replacement=_shapes.blocked(value, tool_name, notice(verdict)),
        replaced=True,
    )
    if _redacted(ctx, first) is None:
        return blocked
    names = _masked_keys(ctx, every)
    if names is None:
        return blocked

    out = value
    pieces: list[str] = []
    for leaf in leaves:
        # One string and no keys: the leaf is the whole, already decided.
        alone = len(leaves) == 1 and not keys
        decision = first if alone else ctx.decide(leaf.scanned, file_path=file_path)
        masked: str | None = leaf.scanned
        if decision.action.value not in _PASS:
            masked = _redacted(ctx, decision)
        # The leaf's key, masked as it is on its own: the same masking in both places.
        prefix = "" if leaf.key is None else f"{names.get(leaf.key, leaf.key)}: "
        if masked is None or not masked.startswith(prefix):
            return blocked
        if masked[len(prefix) :] != leaf.text:
            if leaf.number:
                return blocked
            out = _put(out, leaf.path, masked[len(prefix) :])
        pieces.append(masked)
    # Every finding in the whole output is one a leaf or a key masked, in the same place:
    # the whole, masked, is the masked leaves and keys joined as they were scanned. A
    # finding across leaves (a key block split over two strings) or one they did not mask
    # makes them differ, and the output is withheld. Counting codes could not tell past
    # the finding cap, where the whole lists only its first findings (int fix 3, B).
    if _redacted(ctx, first) != "\n".join([*pieces, *(names.get(key, key) for key in keys)]):
        return blocked
    if names:
        try:
            out = _renamed(out, names)
        except _KeyClash:
            return blocked
    return replace(verdict, replacement=out, replaced=True, redacted=True)


def _masked_keys(ctx: Context, keys: set[str]) -> dict[str, str] | None:
    """Each key that holds a finding, masked as a value would be (all keys in one scan
    first, each on its own only when that finds something); None when one cannot be.
    Known keys (``_shapes.KNOWN_KEYS``) are left to the whole and their leaf: a finding in
    one would make those differ from it, and the output would be withheld."""
    from . import _shapes

    ordered = sorted(key for key in keys if not _shapes.safe_key(key))
    if not ordered or ctx.decide("\n".join(ordered)).action.value in _PASS:
        return {}
    names: dict[str, str] = {}
    for key in ordered:
        decision = ctx.decide(key)
        if decision.action.value in _PASS:
            continue
        masked = _redacted(ctx, decision)
        if masked is None:
            return None
        names[key] = masked
    return names


class _KeyClash(Exception):
    """Two keys of one object would be the same once masked."""


def _renamed(value: Any, names: Mapping[str, str]) -> Any:
    """``value`` with every object key in ``names`` replaced by its masked form."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            name = names.get(str(key), key)
            if name in out:
                raise _KeyClash
            out[name] = _renamed(item, names)
        return out
    if isinstance(value, list):
        return [_renamed(item, names) for item in value]
    return value


def check_path(ctx: Context, path: str, *, event: str) -> Verdict:
    """A file about to be read, judged by its path alone (``file_read_pre``)."""
    from . import _paths

    codes = _paths.sensitive(path, ctx.cwd)
    if not codes:
        return ALLOW
    action = ctx.resolve(["sensitive_path"] * len(codes), event=event)
    return Verdict(
        action,
        action,
        tuple(sorted((code, 1) for code in codes)),
        rule="path",
        classes=(("sensitive_path", len(codes)),),
    )


def _shown_path(codes: list[str], action: str) -> Verdict:
    return Verdict(
        action,
        action,
        tuple(sorted((code, 1) for code in codes)),
        rule="read",
        classes=(("sensitive_path", len(codes)),),
    )


def check_reads(ctx: Context, tool_name: str, tool_input: Any, *, event: str) -> Verdict:
    """A call that would show a sensitive file without being a file read: a shell command
    that prints one, or a search inside one (``_reads``). Decided as the host's own read of
    that path is (``event``, its ``file_read_pre`` row)."""
    from . import _reads, _selfprotect, _shell

    try:
        codes = _reads.shown(tool_name, tool_input, ctx.cwd)
    except _shell.Unread:
        action = ctx.resolve(["scan_error"])
        classes = (("scan_error", 1),)
        return Verdict(action, action, ((_selfprotect.BUDGET, 1),), rule="self", classes=classes)
    if not codes:
        return ALLOW
    return _shown_path(codes, ctx.resolve(["sensitive_path"] * len(codes), event=event))


def check_mentions(ctx: Context, prompt: str, *, path_event: str, content_event: str) -> Verdict:
    """The files a prompt mentions with ``@``. The client reads them itself, with no tool
    call, and a prompt cannot be masked: a sensitive path or a secret inside blocks it."""
    from ..engine import MAX_SCAN_CHARS
    from . import _paths, _reads

    found: list[Verdict] = []
    for path, text in _reads.mentioned(prompt, ctx.cwd, MAX_SCAN_CHARS):
        codes = _paths.sensitive(path, ctx.cwd)
        if codes:
            action = ctx.resolve(["sensitive_path"] * len(codes), event=path_event)
            found.append(replace(_shown_path(codes, action), rule="mention-path"))
        verdict = check_text(replace(ctx, event=content_event), text, file_path=path)
        found.append(replace(verdict, rule="mention"))
    return combine(*found)


def check_self(ctx: Context, tool_name: str, tool_input: Any) -> Verdict:
    """Self-protection: an agent tool call that would change GuardTrellis's own hook
    entries, the host config files it writes, its config or its binary. Decided as a
    ``scan_error`` (GuardTrellis cannot vouch for the call), so every blocking policy
    blocks it and ``audit`` only warns."""
    from . import _selfprotect

    code = _selfprotect.inspect(
        tool_name, tool_input, cwd=ctx.cwd, project_root=ctx.project_root, extra=ctx.protected
    )
    if code is None:
        return ALLOW
    action = ctx.resolve(["scan_error"])
    return Verdict(action, action, ((code, 1),), rule="self", classes=(("scan_error", 1),))


# --- Wording ----------------------------------------------------------------------------


def codes_text(verdict: Verdict) -> str:
    """``code (count), ...``: finding codes and counts only."""
    return ", ".join(f"{code} ({count})" for code, count in verdict.codes) or "no findings"


def reason(verdict: Verdict, subject: str) -> str:
    """Why ``subject`` (``this prompt``, ``this tool call``...) was blocked."""
    found = codes_text(verdict)
    if verdict.rule == "self":
        codes = {code for code, _ in verdict.codes}
        if "self_protection_git_index_refused" in codes:
            return (
                f"GuardTrellis blocked {subject}: the repository's git index names a file git "
                f"would refuse to write (outside the work tree, or in .git), so git could "
                f"write outside it ({found}). Ask the user to check the index."
            )
        if "self_protection_budget_exceeded" in codes:
            return (
                f"GuardTrellis blocked {subject}: its shell commands took too long to check "
                f"for changes to GuardTrellis's own configuration ({found}). Ask the user to "
                f"run it."
            )
        if "self_protection_git_index_unknown" in codes:
            return (
                f"GuardTrellis blocked {subject}: it could rewrite GuardTrellis's own hook "
                f"configuration, and the repository's git index cannot be checked (split, "
                f"too large, missing or unreadable) ({found}). Ask the user to run it."
            )
        return (
            f"GuardTrellis blocked {subject}: it would change GuardTrellis's own hook "
            f"configuration, settings or binary ({found}). Ask the user to make this change."
        )
    if verdict.rule == "path":
        return (
            f"GuardTrellis blocked {subject}: the path matches a sensitive-file rule ({found}). "
            "Ask the user for the specific value you need instead."
        )
    if verdict.rule == "read":
        return (
            f"GuardTrellis blocked {subject}: it would show a file that matches a "
            f"sensitive-file rule ({found}). Ask the user for the specific value you need instead."
        )
    if verdict.rule == "mention-path":
        return (
            f"GuardTrellis blocked {subject}: a file it mentions with @ matches a sensitive-file "
            f"rule ({found}). Remove the mention, or write only the part that is needed."
        )
    if any(cls == "scan_error" for cls, _ in verdict.classes):
        return f"GuardTrellis could not check {subject} ({found}), so it was blocked."
    if verdict.rule == "mention":
        return (
            f"GuardTrellis blocked {subject}: a file it mentions with @ contains {found}. "
            "Remove the mention, or the sensitive value from the file, and try again."
        )
    return (
        f"GuardTrellis blocked {subject}: it contains {found}. "
        "Remove the sensitive value and try again."
    )


def warning(verdict: Verdict, subject: str) -> str:
    """The notice attached when ``subject`` is let through with a warning."""
    return (
        f"GuardTrellis warning: {subject} may contain sensitive data ({codes_text(verdict)}). "
        "Do not repeat or store it."
    )


def unchecked_warning(verdict: Verdict, subject: str) -> str:
    """The notice attached when ``subject`` could not be read or parsed (a scan error) and
    the policy lets it through (``audit``)."""
    return (
        f"GuardTrellis warning: it could not check {subject} ({codes_text(verdict)}), and "
        "the policy in force lets it through unchecked."
    )


def notice(verdict: Verdict) -> str:
    """What the model sees instead of tool output GuardTrellis withheld."""
    return f"[GuardTrellis withheld this tool output: {codes_text(verdict)}]"


def redaction_note(verdict: Verdict) -> str:
    return f"GuardTrellis redacted this tool output ({codes_text(verdict)})."


def iter_strings(value: Any) -> Iterator[tuple[str | None, str]]:
    """Every string leaf of a JSON value with the key that holds it."""
    for leaf in _walk(value)[0]:
        yield leaf.key, leaf.text
