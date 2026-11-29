"""Chunked, normalised scanning that turns findings into allow, log, warn, redact or block,
failing closed in blocking mode. Behaviour is defined by docs/spec/decision-table.md.

How ``decide`` works:

1. **Normalise first.** Besides the text itself, the detectors read a normalised view
   (invisible and default-ignorable characters removed, each other character folded with
   NFKC) when it differs from the text, so a token split by a zero-width space or written
   in fullwidth letters is still found. Spans always point back to the original text.
2. **Scan in chunks.** Each view is read in windows of CHUNK_CHARS (100,000, the private
   budget of the URI and Stripe detectors) that overlap by OVERLAP_CHARS (16,400); neither
   is a public argument. A finding belongs to the one window whose owned range holds its
   start; the owned ranges split each overlap in half, so the owner always sees at least
   8,200 characters on either side of a finding. Every finding is therefore reported once,
   with the same context it would have in one whole-text scan.
3. **Track key blocks.** A private-key block is re-measured on the whole view from its
   ``-----BEGIN`` header to the matching ``-----END`` footer, however many windows it spans;
   with no footer it runs to the end of the text, as in a whole-text scan.
4. **Cap the report.** Past the finding cap a detector lists its first findings and an
   ``over_cap`` marker; the engine reports at most ``MAX_FINDINGS`` findings plus one
   marker, and a redaction masks the whole window whose findings were not all listed.
5. **Decide.** Each finding gets its class (``guardtrellis.detectors.catalogue``), the
   policy's action for the event kind, fitted to what the host event can do; the most
   severe action wins (``resolve_action``). A detector failure is a ``scan_error``.
"""

from __future__ import annotations

import bisect
import importlib
import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from types import MappingProxyType
from typing import Any, cast

from . import policies
from .guard import FINDING_LIMIT_EXCEEDED, MAX_FINDINGS, OVER_CAP, Scanner, capped_findings
from .models import Action, Check, Decision, DecisionAction, Finding, Stage
from .scanners import InvisibleScanner, PIIScanner, SecretScanner

__all__ = [
    "CHUNK_CHARS",
    "OVERLAP_CHARS",
    "Detector",
    "Found",
    "Hit",
    "NormalizedText",
    "decide",
    "default_detectors",
    "find",
    "normalize",
    "resolve_action",
]

CHUNK_CHARS = 100_000
OVERLAP_CHARS = 16_400

_SEVERITY = tuple(DecisionAction)
_STAGES = {
    "prompt": Stage.INPUT,
    "file_read_pre": Stage.INPUT,
    "file_read_content": Stage.RETRIEVAL,
    "tool_args": Stage.TOOL,
    "tool_output": Stage.TOOL,
    "tool_error": Stage.TOOL,
}
_PLACEHOLDERS = (("secret", "[SECRET]"), ("secret_weak", "[SECRET]"), ("pii", "[PII]"))
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
SCANNER_ERROR = "scanner_error"
# Codes the engine itself reports, with their decision-table classes.
_ENGINE_CLASSES = {SCANNER_ERROR: "scan_error"}


# --- Decision table ---------------------------------------------------------------------


def _fit(wanted: str, can: frozenset[str]) -> DecisionAction:
    """Step 4 of decision-table.md: the first of the wanted action and its fallbacks the
    host event can take; log when none of them is possible (every host event can log)."""
    for action in (wanted, *policies.load_table()["degrade"][wanted]):
        if action in can:
            return DecisionAction(action)
    return DecisionAction.LOG


def _event(
    host: str | None, event: str | None, kind: str | None
) -> tuple[str, frozenset[str], policies.HostEvent | None]:
    if host is not None or event is not None:
        if host is None or event is None:
            raise ValueError("host and event go together")
        spec = policies.host_event(host, event)
        if kind is not None and kind != spec.kind:
            raise ValueError("kind does not match the host event")
        return spec.kind, spec.can, spec
    if kind is None or kind not in policies.EVENT_KINDS:
        raise ValueError("Give a host and event, or a known event kind")
    return kind, frozenset(policies.ACTIONS), None


def resolve_action(
    *,
    policy: str,
    classes: Iterable[str],
    host: str | None = None,
    event: str | None = None,
    kind: str | None = None,
) -> DecisionAction:
    """The decision-table action for findings of ``classes`` on one event.

    Give ``host`` and ``event`` (a key of ``host_events``) to fit the action to that host,
    or only ``kind`` for an event kind with every action available. No classes means allow.
    Unknown policies, hosts and events raise ValueError; a caller that cannot decide must
    fail closed itself.
    """
    rules = policies.policy(policy)
    kind, can, _ = _event(host, event, kind)
    chosen = [_fit(rules.wanted(kind, cls), can) for cls in classes]
    return max(chosen, key=_SEVERITY.index, default=DecisionAction.ALLOW)


# --- Normalisation ----------------------------------------------------------------------

# Characters removed from the normalised view: C0/C1 controls except tab, LF and CR, every
# format character (Cf) and the other default-ignorable code points. A test checks this
# covers every Cc and Cf character of the running Python's Unicode database.
_INVISIBLE_CLASS = (
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f"
    "\u0890\u0891\u08e2\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\U000110bd\U000110cd"
    "\U00013430-\U0001345f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff"
)
_INVISIBLE = re.compile(f"[{_INVISIBLE_CLASS}]")
_SPECIAL = re.compile(r"[^\t\n\r\x20-\x7e]+")


@dataclass(frozen=True)
class NormalizedText:
    """A normalised view of a text, with a map from view positions back to the text.

    The map is a list of segments: in a linear segment the view and the text advance
    together; an expanded segment is one source character that NFKC turned into several.
    """

    text: str
    _starts: tuple[int, ...]
    _origins: tuple[int, ...]
    _linear: tuple[bool, ...]

    def position(self, index: int) -> int:
        """The index in the original text of the character at ``index`` in the view."""
        segment = bisect.bisect_right(self._starts, index) - 1
        origin = self._origins[segment]
        return origin + (index - self._starts[segment]) if self._linear[segment] else origin

    def span(self, start: int, end: int) -> tuple[int, int]:
        """The original span covering view characters ``start`` to ``end`` (half-open)."""
        if not 0 <= start < end <= len(self.text):
            raise ValueError("Invalid view span")
        return self.position(start), self.position(end - 1) + 1


def normalize(text: str) -> NormalizedText | None:
    """The normalised view of ``text``, or None when it would equal ``text``."""
    if _INVISIBLE.search(text) is None and (
        text.isascii() or unicodedata.is_normalized("NFKC", text)
    ):
        return None
    pieces: list[str] = []
    starts: list[int] = []
    origins: list[int] = []
    linear: list[bool] = []
    size = 0

    def emit(piece: str, origin: int, expanded: bool = False) -> None:
        nonlocal size
        if expanded or not linear or not linear[-1] or origins[-1] + (size - starts[-1]) != origin:
            starts.append(size)
            origins.append(origin)
            linear.append(not expanded)
        pieces.append(piece)
        size += len(piece)

    cursor = 0
    for match in _SPECIAL.finditer(text):
        if match.start() > cursor:
            emit(text[cursor : match.start()], cursor)
        run, base = match.group(), match.start()
        if _INVISIBLE.search(run) is None and unicodedata.is_normalized("NFKC", run):
            emit(run, base)
        else:
            for offset, char in enumerate(run):
                if _INVISIBLE.match(char):
                    continue
                folded = unicodedata.normalize("NFKC", char) if char > "\x7f" else char
                if len(folded) == 1:
                    emit(folded, base + offset)
                elif folded:
                    emit(folded, base + offset, expanded=True)
        cursor = match.end()
    if cursor < len(text):
        emit(text[cursor:], cursor)
    if not starts:
        # Everything was removed; keep one segment so positions stay defined.
        starts, origins, linear = [0], [0], [True]
    return NormalizedText("".join(pieces), tuple(starts), tuple(origins), tuple(linear))


# --- Chunked detection ------------------------------------------------------------------


@dataclass(frozen=True)
class Detector:
    """A scanner the engine runs, and the finding classes its codes fall in.

    ``normalized`` False reads only the original text (the invisible-character detector
    would find nothing in a view that has them removed).
    """

    name: str
    classes: frozenset[str]
    scanner: Callable[[], Scanner]
    normalized: bool = True


def default_detectors() -> tuple[Detector, ...]:
    """The built-in detectors behind every hook policy, with the URI and Stripe opt-ins on.

    Each scanner runs in BLOCK mode so it only reports; the engine decides and masks.
    """
    return (
        Detector(
            "secrets",
            frozenset({"secret", "secret_weak"}),
            lambda: SecretScanner(action=Action.BLOCK, connection_strings=True, stripe_keys=True),
        ),
        Detector("pii", frozenset({"pii"}), lambda: PIIScanner(action=Action.BLOCK)),
        Detector(
            "invisible",
            frozenset({"invisible"}),
            lambda: InvisibleScanner(action=Action.BLOCK),
            normalized=False,
        ),
    )


@dataclass(frozen=True)
class Hit:
    """A finding in original-text positions, the detector that made it, and whether it
    reports a failed scan rather than something found."""

    finding: Finding
    detector: str
    failed: bool = False


@dataclass
class Found:
    """Everything the detectors found in one text, before any policy is applied.

    ``hits`` are deduplicated across windows and views and carry original-text positions;
    ``overflow`` holds the original spans of windows whose findings were not all listed.
    """

    hits: list[Hit]
    overflow: list[tuple[int, int]]


_KEY_BLOCK_CODES = frozenset({"secret_private_key"})
_KEY_HEADER = re.compile(r"-----BEGIN ([A-Z0-9][A-Z0-9 ]{0,62})-----")


class _KeyBlocks:
    """Measures each private-key block on a whole view, with one search per footer label."""

    def __init__(self, view: str):
        self.view = view
        self.known: dict[str, tuple[int, int]] = {}

    def end(self, start: int, fallback: int) -> int:
        header = _KEY_HEADER.match(self.view, start)
        if header is None:
            return fallback
        footer = f"-----END {header.group(1)}-----"
        searched, found = self.known.get(footer, (-1, -1))
        if not (0 <= searched <= header.end() and (found < 0 or header.end() <= found)):
            searched, found = header.end(), self.view.find(footer, header.end())
            self.known[footer] = (searched, found)
        return len(self.view) if found < 0 else found + len(footer)


def _windows(size: int, chunk: int, overlap: int) -> list[tuple[int, int, int, int]]:
    """(window start, window end, owned start, owned end) covering ``size`` characters."""
    if size <= chunk:
        return [(0, size, 0, size)]
    step, half = chunk - overlap, overlap // 2
    windows = []
    start = 0
    while True:
        end = min(start + chunk, size)
        last = end == size
        owned_start = 0 if start == 0 else start + half
        owned_end = size if last else start + step + half
        windows.append((start, end, owned_start, owned_end))
        if last:
            return windows
        start += step


def _check(scanner: Scanner, window: str, stage: Stage) -> Check | None:
    """The detector's answer, or None when it failed or broke the Check rules ``Guard``
    enforces: a non-allow answer needs findings, allow has none, codes are static
    lowercase identifiers and spans lie inside the window."""
    try:
        with capped_findings():
            check = scanner.scan(window, stage=stage)
    except Exception:
        return None
    if not isinstance(check, Check) or not isinstance(check.action, Action):
        return None
    if bool(check.findings) == (check.action == Action.ALLOW):
        return None
    for item in check.findings:
        if not isinstance(item, Finding) or not isinstance(item.code, str):
            return None
        if not _CODE.fullmatch(item.code):
            return None
        if item.start is None and item.end is None:
            continue
        if type(item.start) is not int or type(item.end) is not int:
            return None
        if not 0 <= item.start < item.end <= len(window):
            return None
    return check


def _scan_view(
    view: str,
    to_original: Callable[[int, int], tuple[int, int]],
    detectors: Sequence[tuple[Detector, Scanner]],
    *,
    stage: Stage,
    chunk: int,
    overlap: int,
    found: Found,
) -> None:
    blocks = _KeyBlocks(view)
    for window_start, window_end, owned_start, owned_end in _windows(len(view), chunk, overlap):
        window = view[window_start:window_end]
        for detector, scanner in detectors:
            check = _check(scanner, window, stage)
            if check is None:
                found.hits.append(Hit(Finding(SCANNER_ERROR), detector.name, failed=True))
                continue
            failed = check.action == Action.ERROR
            for item in check.findings:
                if item.start is None and item.code in (OVER_CAP, FINDING_LIMIT_EXCEEDED):
                    if window:
                        found.overflow.append(to_original(window_start, window_end))
                    continue
                if not _known_code(item.code):
                    # A code the catalogue does not list may carry anything; never echo it.
                    found.hits.append(Hit(Finding(SCANNER_ERROR), detector.name, failed=True))
                    continue
                if item.start is None or item.end is None:
                    found.hits.append(Hit(Finding(item.code), detector.name, failed))
                    continue
                if failed:
                    found.hits.append(Hit(Finding(item.code), detector.name, failed))
                    continue
                start, end = window_start + item.start, window_start + item.end
                if not owned_start <= start < owned_end:
                    continue
                if item.code in _KEY_BLOCK_CODES:
                    end = blocks.end(start, len(view) if end == window_end else end)
                elif end == window_end < len(view):
                    # Longer than any bounded format: cover through the end, as for an
                    # incomplete key block, rather than report a truncated span.
                    end = len(view)
                start, end = to_original(start, end)
                found.hits.append(Hit(Finding(item.code, start, end), detector.name))


def _dedupe(hits: list[Hit]) -> list[Hit]:
    """One hit per finding: identical spans collapse, and overlapping spans of one code
    (the same secret seen in the text and in its normalised view) merge into their union."""
    unplaced: dict[tuple[str, str, bool], Hit] = {}
    spans: dict[tuple[str, str], list[tuple[int, int]]] = {}
    for hit in hits:
        start, end = hit.finding.start, hit.finding.end
        if start is None or end is None:
            unplaced.setdefault((hit.finding.code, hit.detector, hit.failed), hit)
        else:
            spans.setdefault((hit.finding.code, hit.detector), []).append((start, end))
    out = list(unplaced.values())
    for (code, detector), items in spans.items():
        items.sort()
        merged: list[list[int]] = []
        for start, end in items:
            if merged and start < merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            elif not merged or (start, end) != tuple(merged[-1]):
                merged.append([start, end])
        out.extend(Hit(Finding(code, start, end), detector) for start, end in merged)
    return out


def _check_sizes(chunk_chars: int, overlap_chars: int) -> None:
    if type(chunk_chars) is not int or not 2 <= chunk_chars <= CHUNK_CHARS:
        raise ValueError("chunk_chars must be an integer from 2 to 100,000")
    if type(overlap_chars) is not int or not 1 <= overlap_chars < chunk_chars:
        raise ValueError("overlap_chars must be a positive integer below chunk_chars")


def find(text: str, detectors: Sequence[Detector], *, stage: Stage = Stage.INPUT) -> Found:
    """Run ``detectors`` over ``text`` and its normalised view, in windows of CHUNK_CHARS
    overlapping by OVERLAP_CHARS. Window sizes are not a public choice: a smaller overlap
    would miss secrets at window edges."""
    return _find(text, detectors, stage=stage, chunk_chars=CHUNK_CHARS, overlap_chars=OVERLAP_CHARS)


def _find(
    text: str,
    detectors: Sequence[Detector],
    *,
    stage: Stage = Stage.INPUT,
    chunk_chars: int,
    overlap_chars: int,
) -> Found:
    """``find`` with chosen window sizes, for tests only."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    _check_sizes(chunk_chars, overlap_chars)
    found = Found([], [])
    built = [(detector, detector.scanner()) for detector in detectors]
    _scan_view(
        text,
        lambda start, end: (start, end),
        built,
        stage=stage,
        chunk=chunk_chars,
        overlap=overlap_chars,
        found=found,
    )
    view = normalize(text)
    folded = [(detector, scanner) for detector, scanner in built if detector.normalized]
    if view is not None and view.text and folded:
        _scan_view(
            view.text,
            view.span,
            folded,
            stage=stage,
            chunk=chunk_chars,
            overlap=overlap_chars,
            found=found,
        )
    found.hits = _dedupe(found.hits)
    return found


# --- Code to class ----------------------------------------------------------------------


# WS1.2 SHIM, remove at merge: WS1.1 provides guardtrellis.detectors.catalogue (PR #15).
# Used only while that module does not exist. It lists the codes this branch's scanners
# emit with the classes WS1.1's catalogue gives them, and falls back the same way.
_SHIM_CLASS_BY_CODE: Mapping[str, str] = MappingProxyType(
    {
        **dict.fromkeys(
            (
                "secret_github_classic",
                "secret_github_fine_grained",
                "secret_aws_access_key_id",
                "secret_private_key",
                "secret_postgresql_uri",
                "secret_mongodb_uri",
                "secret_stripe_secret_test",
                "secret_stripe_secret_live",
                "secret_stripe_restricted_test",
                "secret_stripe_restricted_live",
                "literal_match",
            ),
            "secret",
        ),
        **dict.fromkeys(("pii_email", "pii_phone", "pii_ssn"), "pii"),
        "invisible_control": "invisible",
        "coverage_partial_encoded": "coverage_partial",
        "finding_limit_exceeded": "over_cap",
        **dict.fromkeys(
            (
                "invalid_text_type",
                "text_limit_exceeded",
                "scanner_error",
                "scanner_timeout",
                "connection_string_configuration_error",
                "connection_string_limit_exceeded",
                "stripe_key_limit_exceeded",
            ),
            "scan_error",
        ),
    }
)


def _shim_finding_class(code: str) -> str:
    known = _SHIM_CLASS_BY_CODE.get(code)
    if known is not None:
        return known
    if code.startswith("secret_"):
        return "secret"
    return "pii" if code.startswith("pii_") else "scan_error"


@cache
def _catalogue() -> tuple[Mapping[str, str], Callable[[str], str]]:
    """WS1.1's CLASS_BY_CODE and finding_class, or the shim while they do not exist."""
    name = "guardtrellis.detectors.catalogue"
    try:
        module: Any = importlib.import_module(name)
    except ModuleNotFoundError as error:
        if error.name != name:
            raise
        return _SHIM_CLASS_BY_CODE, _shim_finding_class
    return module.CLASS_BY_CODE, cast(Callable[[str], str], module.finding_class)


def _default_classifier() -> Callable[[str], str]:
    return _catalogue()[1]


def _known_code(code: str) -> bool:
    return code in _ENGINE_CLASSES or code in _catalogue()[0]


# --- Decisions --------------------------------------------------------------------------


def _mask(text: str, spans: list[tuple[int, int, str]]) -> str:
    """Replace each merged span: removed when only invisible characters asked for it,
    otherwise one placeholder named for the most sensitive class inside it."""
    merged: list[tuple[int, int, set[str]]] = []
    for start, end, cls in sorted(spans):
        if merged and start < merged[-1][1]:
            previous = merged[-1]
            merged[-1] = (previous[0], max(previous[1], end), previous[2] | {cls})
        else:
            merged.append((start, end, {cls}))
    parts, cursor = [], 0
    for start, end, classes in merged:
        parts.append(text[cursor:start])
        if classes != {"invisible"}:
            names = [label for cls, label in _PLACEHOLDERS if cls in classes]
            parts.append(names[0] if names else "[REDACTED]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def decide(
    text: str,
    *,
    policy: str = policies.DEFAULT_POLICY,
    host: str | None = None,
    event: str | None = None,
    kind: str | None = None,
    classify: Callable[[str], str] | None = None,
    detectors: Sequence[Detector] | None = None,
) -> Decision:
    """Scan ``text`` for one event and decide what happens to it.

    Give ``host`` and ``event`` for a hook, or only ``kind`` for an event kind with every
    action available. ``classify`` maps a finding code to its class (default: the detector
    catalogue); ``detectors`` replaces the built-in detectors. Path rules for
    ``file_read_pre`` are not content scans: resolve them with ``resolve_action``.
    """
    return _decide(
        text,
        policy=policy,
        host=host,
        event=event,
        kind=kind,
        classify=classify,
        detectors=detectors,
        chunk_chars=CHUNK_CHARS,
        overlap_chars=OVERLAP_CHARS,
    )


def _decide(
    text: str,
    *,
    policy: str = policies.DEFAULT_POLICY,
    host: str | None = None,
    event: str | None = None,
    kind: str | None = None,
    classify: Callable[[str], str] | None = None,
    detectors: Sequence[Detector] | None = None,
    chunk_chars: int,
    overlap_chars: int,
) -> Decision:
    """``decide`` with chosen window sizes, for tests only."""
    rules = policies.policy(policy)
    kind, can, spec = _event(host, event, kind)
    classify = classify or _default_classifier()
    selected = [
        detector
        for detector in (default_detectors() if detectors is None else detectors)
        if any(rules.wanted(kind, cls) != "allow" for cls in detector.classes)
    ]
    found = (
        _find(
            text,
            selected,
            stage=_STAGES[kind],
            chunk_chars=chunk_chars,
            overlap_chars=overlap_chars,
        )
        if selected
        else Found([], [])
    )

    rows: list[tuple[Finding, str, str]] = []
    for hit in found.hits:
        code = hit.finding.code
        try:
            cls = "scan_error" if hit.failed else _ENGINE_CLASSES.get(code) or classify(code)
        except Exception:
            cls = "scan_error"
        if cls not in policies.FINDING_CLASSES:
            cls = "scan_error"
        wanted = rules.wanted(kind, cls)
        if wanted != "allow":
            rows.append((hit.finding, cls, wanted))
    rows.sort(
        key=lambda row: (row[0].start is not None, row[0].start or 0, row[0].end or 0, row[0].code)
    )
    listed = [finding for finding, _, _ in rows]
    classes = [cls for _, cls, _ in rows]
    wanted_actions = [wanted for _, _, wanted in rows]
    if len(listed) > MAX_FINDINGS or found.overflow:
        over_cap = rules.wanted(kind, "over_cap")
        listed = [*listed[:MAX_FINDINGS], Finding(OVER_CAP)]
        if over_cap != "allow":
            classes.append("over_cap")
            wanted_actions.append(over_cap)

    final = max((_fit(w, can) for w in wanted_actions), key=_SEVERITY.index, default=None)
    final = final or DecisionAction.ALLOW
    wanted_max = max((DecisionAction(w) for w in wanted_actions), key=_SEVERITY.index, default=None)
    wanted_max = wanted_max or DecisionAction.ALLOW

    masked: str | None = None
    if "scan_error" not in classes:
        spans = [
            (finding.start, finding.end, cls)
            for finding, cls, wanted in rows
            if wanted in ("redact", "block")
            and finding.start is not None
            and finding.end is not None
        ]
        if rules.wanted(kind, "over_cap") in ("redact", "block"):
            spans.extend((start, end, "over_cap") for start, end in found.overflow)
        masked = _mask(text, spans)
    if final in (DecisionAction.ALLOW, DecisionAction.LOG, DecisionAction.WARN):
        delivered: str | None = text
    elif final == DecisionAction.REDACT:
        delivered = masked
    else:
        delivered = None

    counts: dict[str, int] = {}
    for cls in classes:
        counts[cls] = counts.get(cls, 0) + 1
    return Decision(
        action=final,
        wanted=wanted_max,
        policy=rules.name,
        kind=kind,
        findings=tuple(listed),
        classes=tuple(sorted(counts.items())),
        text=delivered,
        masked=masked,
        host=spec.host if spec else None,
        event=spec.event if spec else None,
    )
