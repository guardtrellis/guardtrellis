"""Local audit log: one JSON line per event, with finding codes and counts only.

``record`` appends what was decided for one hook event: schema version, UTC time, SDK
version, host, event and event kind, policy, action, finding codes with counts, duration
and outcome. Never matched text, positions, lengths, file paths, prompts, tool arguments or
outputs; there is no correlation id. Each value comes from a fixed vocabulary (known hosts,
events, policies, actions, outcomes and catalogue codes); anything else is written as
``unknown`` or ``unknown_code``.

The log is local and per user (see ``default_path``), in a 0700 directory as 0600 files,
never written through a symlink, and rotated by size (5 MB, five old files, by default).
It lives only in a folder the user owns that no one else can write to: a shared folder
such as /tmp is refused, sticky bit or not. Many processes can append at once: each record
is one ``os.write`` of one line under 4 KB.

Auditing never changes a decision and never raises: ``record`` returns False when the
record was not written, and the first failure in a process prints one line to stderr that
names only the kind of failure. For ``guardtrellis doctor``, ``location_problem`` names
that reason without writing, and ``last_records`` and ``counts_by_action`` read the log
back. GuardTrellis sends nothing anywhere: docs/privacy.md.

Implemented by WS1.7 Logging and audit.
"""

from __future__ import annotations

import json
import os
from contextlib import closing
from pathlib import Path

from ..models import Decision
from . import _record, _store
from ._record import FIELDS, MAX_LINE_BYTES, OUTCOMES, SCHEMA_VERSION, AuditRecord
from ._store import DEFAULT_BACKUPS, DEFAULT_MAX_BYTES, default_path

__all__ = [
    "DEFAULT_BACKUPS",
    "DEFAULT_MAX_BYTES",
    "FIELDS",
    "MAX_LINE_BYTES",
    "OUTCOMES",
    "SCHEMA_VERSION",
    "AuditRecord",
    "counts_by_action",
    "default_path",
    "last_records",
    "location_problem",
    "record",
]

PathArg = str | os.PathLike[str]
_RECORD_START = b'{"' + FIELDS[0].encode() + b'":'


def record(
    decision: Decision | None,
    *,
    host: str,
    event: str,
    policy: str,
    duration_ms: float,
    outcome: str = "ok",
    action: str | None = None,
    enabled: bool = True,
    path: PathArg | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    backups: int = DEFAULT_BACKUPS,
    lock_wait: float | None = None,
) -> bool:
    """Append one record for one event. True when it was written (or auditing is off).

    ``decision`` is the engine's answer, or None when there is none (an event decided by
    path rules, or one that failed before a decision). ``host`` and ``event`` name the host
    event as in the decision table (``claude-code``, ``PreToolUse``); ``policy`` the policy
    applied. ``outcome`` is one of OUTCOMES (``ok``, ``timeout``, ``error``, ...); ``ok``
    with a decision that could not check becomes ``scan_error``. ``action`` is what was
    enforced when it differs from the decision's (a timeout that failed closed), and is
    required to record an action without a decision.

    ``enabled=False`` writes nothing. ``path`` replaces the per-user log file (absolute);
    ``max_bytes`` and ``backups`` set rotation (clamped to at least 4 KB and one file).
    ``lock_wait`` bounds the wait for the log's lock (seconds, in all) and makes the lock
    required: past it the record is not written (``lock_timeout``). A hook passes it, as
    it writes its record before its answer.

    Never raises and never changes ``decision``. On failure returns False, and the first
    failure in a process prints one stderr line that names only the kind of failure.
    """
    if not enabled:
        return True
    try:
        _, line = _record.build(
            decision,
            host=host,
            event=event,
            policy=policy,
            duration_ms=duration_ms,
            outcome=outcome,
            action=action,
        )
        target = _target(path)
        _store.append(
            target,
            line,
            max_bytes=_store.clamp_max_bytes(max_bytes),
            backups=_store.clamp_backups(backups),
            dedicated=_is_default(target),
            lock_wait=lock_wait,
        )
    except Exception as error:
        _store.warn_once(error)
        return False
    return True


def _parse_line(line: bytes) -> AuditRecord | None:
    try:
        value = json.loads(line)
        return AuditRecord.from_dict(value) if isinstance(value, dict) else None
    except (ValueError, TypeError, RecursionError):
        return None  # a torn, foreign or tampered line is not a record


def _parse(data: bytes) -> list[AuditRecord]:
    records = []
    for line in data.split(b"\n"):
        if not line or len(line) > 2 * MAX_LINE_BYTES:
            continue
        item = _parse_line(line)
        if item is None and (start := line.rfind(_RECORD_START)) > 0:
            item = _parse_line(line[start:])  # a record glued to a torn line before it
        if item is not None:
            records.append(item)
    return records


def _target(path: PathArg | None) -> Path:
    return Path(path) if path is not None else _store.default_path()


def _is_default(target: Path) -> bool:
    """Whether ``target`` is the per-user default log, whose folder is GuardTrellis's own."""
    try:
        return target == _store.default_path()
    except Exception:
        return False  # no home folder: then no path is the default


def last_records(n: int = 20, *, path: PathArg | None = None) -> list[AuditRecord]:
    """The newest ``n`` records across the log and its rotated files, oldest first.

    Lines that are not valid records are skipped. Empty when there is no log. Raises
    OSError when a log file exists but cannot be read, or is a symlink.
    """
    if n <= 0:
        return []
    newest_first: list[AuditRecord] = []
    target = _target(path)
    with closing(_store.read_files(target, dedicated=_is_default(target))) as files:
        for data in files:
            newest_first.extend(reversed(_parse(data)))
            if len(newest_first) >= n:
                break
    return newest_first[:n][::-1]


def counts_by_action(*, path: PathArg | None = None) -> dict[str, int]:
    """How many records each action has, across the log and its rotated files.

    Lines that are not valid records are skipped. Empty when there is no log. Raises
    OSError when a log file exists but cannot be read, or is a symlink.
    """
    counts: dict[str, int] = {}
    target = _target(path)
    with closing(_store.read_files(target, dedicated=_is_default(target))) as files:
        for data in files:
            for item in _parse(data):
                counts[item.action] = counts.get(item.action, 0) + 1
    return dict(sorted(counts.items()))


def location_problem(*, path: PathArg | None = None) -> str | None:
    """Why a record could not be written to the log, as a fixed reason, or None.

    For ``guardtrellis doctor``: it looks without creating or changing anything. Reasons
    include ``loose_directory`` (a folder others can write to, ``/tmp`` included),
    ``not_owner``, ``symlink``, ``not_regular``, ``linked`` and ``relative_path``.
    """
    try:
        target = _target(path)
        return _store.problem(target, dedicated=_is_default(target))
    except Exception as error:
        return _store.failure_reason(error)
