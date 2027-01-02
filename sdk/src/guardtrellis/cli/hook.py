"""``guardtrellis hook HOST --protocol 1 [--policy NAME] [--event NAME]``: answer one agent
host hook event (docs/spec/hook-cli.md).

One JSON event in on stdin (at most 16 MiB), one JSON object out on stdout in the host's own
format, and nothing else on stdout. Exit 0 whenever a decision was written. When no
decision can be made (unreadable or oversized stdin, invalid JSON, a wrong shape, an
unknown host, event or policy, an unsupported protocol, an internal error or the internal
deadline) the host's block or deny response is written where the event allows one, and the
exit status is 2, so hosts that act on exit codes block too. The exception is an answer
that replaces tool output (``updatedToolOutput``, ``modifiedResult``,
``updated_mcp_tool_output``, Codex's post-tool block) or a Copilot prompt
(``modifiedTransformedPrompt``): hosts read stdout only on exit 0, and there exit 2 does
not block, so that answer exits 0. Diagnostics go to
stderr and name only the kind of failure, never event text.

An event that was not read (over 16 MiB), not parsed (not valid JSON, or nested deeper
than ``hooks._json.MAX_DEPTH``) or not of a shape the host module takes (a missing or
mistyped field, an unknown event, an event name the payload contradicts) is a
``scan_error`` with its own code (``event_too_large``, ``event_invalid_json``,
``event_too_deep``, ``event_bad_shape``, ``event_unknown``), decided by the policy like
any scan error: every blocking policy fails closed as above, and ``audit``, which never
blocks, answers the host's warning for the event named by its payload or ``--event`` (its
plain allow where the event cannot warn, or when it is not known) with exit 0. Nothing of
an unread payload is read to decide it. The code is on stderr and in the audit record
either way.

The event is read and parsed before anything heavy is imported. The internal deadline
(``DEADLINE_SECONDS``, counted from the start of ``main``, so config loading is inside it)
is shorter than every timeout ``guardtrellis install`` writes, so a slow config load or
scan fails closed here instead of timing out on a host where a timeout lets the call
through (Copilot). Under ``audit``, which never blocks, the deadline answers the host's
warning (or plain allow) with exit 0 instead, and ``deadline_exceeded`` is logged; before
config is loaded the policy in force is not known, and the deadline fails closed.

Each event's audit record is written before its answer, so a host that kills the hook once
it has read the answer keeps the record. The record waits for the log's lock at most
``AUDIT_LOCK_WAIT_SECONDS``; past it the answer goes out without the record and stderr says
``audit record not written (lock_timeout)``.
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import ModuleType
from typing import Any

MAX_EVENT_BYTES = 16 * 1024 * 1024
DEADLINE_SECONDS = 20.0
PROTOCOLS = ("1",)
_BOM = b"\xef\xbb\xbf"
_USAGE = "usage: guardtrellis hook HOST --protocol 1 [--policy NAME] [--event NAME]"


class _Failure(Exception):
    """No decision: ``outcome`` is the audit outcome, ``message`` what the host shows.
    ``code`` is the scan-error code when the event was read but could not be scanned
    (too large, not JSON, too deep, the wrong shape, an unknown event), which the policy
    decides; None when no decision can be made at all (always fails closed)."""

    def __init__(self, outcome: str, message: str | None = None, code: str | None = None):
        super().__init__(outcome)
        self.outcome = outcome
        self.message = message or f"GuardTrellis could not check this event ({outcome})"
        self.code = code


# A parsed event the host module cannot take: the scan-error code for its outcome.
_SHAPE_CODES = {"bad_event": "event_bad_shape", "unknown_event": "event_unknown"}


@dataclass(frozen=True)
class _Args:
    host: str | None
    protocol: str | None
    policy: str | None
    event: str | None
    problem: str | None = None


def _parse(args: Sequence[str]) -> _Args:
    values: dict[str, str] = {}
    positional: list[str] = []
    problem = None
    index = 0
    while index < len(args):
        item = args[index]
        name, separator, value = item.partition("=")
        if name in ("--protocol", "--policy", "--event"):
            if not separator:
                index += 1
                if index >= len(args):
                    problem = f"{name} needs a value"
                    break
                value = args[index]
            if name in values:
                problem = f"{name} given twice"
            values[name] = value
        elif item.startswith("-"):
            problem = "unknown option"
        else:
            positional.append(item)
        index += 1
    if len(positional) != 1:
        problem = problem or "give exactly one host"
    return _Args(
        positional[0] if positional else None,
        values.get("--protocol"),
        values.get("--policy"),
        values.get("--event"),
        problem,
    )


# How long past the internal deadline the answer may take to drain into a slow pipe; still
# well inside every host timeout guardtrellis install writes (30 s).
WRITE_GRACE_SECONDS = 3.0
# The audit record is written before the answer, so a host that kills the hook once it has
# read the answer cannot lose it (WS2 review 2, integrator decision). It may hold the answer
# back this long at most, waiting for the log's lock; past it the answer goes out without
# the record, and stderr says so (``audit record not written (lock_timeout)``).
AUDIT_LOCK_WAIT_SECONDS = 0.05
# How long the deadline timer leaves the main thread, once it has claimed the answer (its
# audit record is being written), to send it before the timer answers instead.
CLAIM_WAIT_SECONDS = 1.0


def _wait_writable(fd: int, timeout: float) -> None:
    try:
        import select

        select.select([], [fd], [], max(0.0, min(timeout, 1.0)))
    except (OSError, ValueError):
        time.sleep(min(timeout, 0.01))  # Windows: select() takes sockets only


def _write_fd(fd: int, data: bytes, deadline: float) -> bool:
    """Write all of ``data`` to ``fd`` or report failure: partial writes and a full
    non-blocking pipe (EAGAIN) are waited out until ``deadline`` (time.monotonic())."""
    view = memoryview(data)
    while view:
        try:
            count = os.write(fd, view)
        except InterruptedError:
            continue
        except BlockingIOError:
            count = 0
        except OSError:
            return False  # EPIPE and the like: the reader is gone
        if count:
            view = view[count:]
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        _wait_writable(fd, remaining)
    return True


def _write_stream(stream: Any, data: bytes, deadline: float) -> bool:
    """For a stdout without a file descriptor (embedding, tests): its buffer's own write,
    every byte of it, then a flush."""
    buffer = stream.buffer
    view = memoryview(data)
    while view:
        count = buffer.write(view)
        if count is None:
            count = 0  # a non-blocking raw stream with no room
        if type(count) is not int or count < 0:
            return False
        view = view[count:]
        if not count:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
    buffer.flush()
    return True


def _write_answer(data: bytes, deadline: float) -> bool:
    stream = sys.stdout
    if stream is None:
        return False
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return _write_stream(stream, data, deadline)
    stream.flush()  # keep order with anything written before (normally nothing)
    return _write_fd(fd, data, deadline)


class _Responder:
    """Writes exactly one response, from the main thread or the deadline timer, whole or
    not at all as far as the result says: a short write is a failed write.

    The thread that will answer first claims the answer, then writes its audit record, then
    sends: the record is on disk before the host can read the answer. The deadline timer,
    finding the main thread's claim, waits CLAIM_WAIT_SECONDS for it to send, then answers
    itself (an audit that hangs never holds the answer back for good)."""

    def __init__(self, deadline: float) -> None:
        self.lock = threading.Lock()
        self.owner: int | None = None
        self.sent = False
        self.sending = threading.Event()
        self.deadline = deadline

    def claim(self) -> bool:
        """Take the answer for this thread: False when another thread has it."""
        me = threading.get_ident()
        with self.lock:
            if self.owner is None and not self.sent:
                self.owner = me
            return self.owner == me and not self.sent

    def take_over(self, wait: float) -> bool:
        """For the deadline timer: the answer, unless another thread claimed it and sends
        within ``wait`` seconds."""
        if self.claim():
            return True
        if self.sending.wait(wait):
            return False
        with self.lock:
            if self.sent:
                return False
            self.owner = threading.get_ident()
            return True

    def send(self, line: str) -> bool | None:
        """True when written, False when writing failed, None when already answered (or
        another thread holds the answer)."""
        me = threading.get_ident()
        with self.lock:
            if self.sent or self.owner not in (None, me):
                return None
            self.sent = True
            self.owner = me
            self.sending.set()
        try:
            return _write_answer((line + "\n").encode("ascii"), self.deadline)
        except Exception:
            return False


def _stderr(message: str) -> None:
    try:
        sys.stderr.write(f"guardtrellis: {message}\n")
        sys.stderr.flush()
    except Exception:
        pass


class _Unread(_Failure):
    """The event could not be read or parsed; ``head`` is what was read of it, for
    working out which tool it was about (never echoed)."""

    def __init__(
        self,
        outcome: str,
        message: str | None = None,
        head: bytes = b"",
        code: str | None = None,
    ):
        super().__init__(outcome, message, code)
        self.head = head


def _read() -> bytes:
    stdin = sys.stdin
    try:
        if stdin is None or stdin.isatty():
            raise _Unread("bad_event", "GuardTrellis got no event on stdin")
        raw = stdin.buffer.read(MAX_EVENT_BYTES + 1)
    except _Failure:
        raise
    except Exception:
        raise _Unread("bad_event") from None
    if not isinstance(raw, bytes):
        raise _Unread("bad_event")
    if len(raw) > MAX_EVENT_BYTES:
        raise _Unread(
            "too_large",
            "GuardTrellis did not read this event: it is over 16 MiB",
            raw[:_SNIFF],
            code="event_too_large",
        )
    return raw


def _load(raw: bytes) -> dict[str, Any]:
    from ..hooks import _json

    try:
        payload = _json.loads(raw.removeprefix(_BOM).decode("utf-8"))
    except _json.JSONTooDeep:
        message = (
            f"GuardTrellis could not check this event: it is nested more than "
            f"{_json.MAX_DEPTH} levels deep"
        )
        raise _Unread("scan_error", message, raw[:_SNIFF], code="event_too_deep") from None
    except (ValueError, UnicodeDecodeError):
        raise _Unread("bad_event", head=raw[:_SNIFF], code="event_invalid_json") from None
    if not isinstance(payload, dict):
        raise _Unread("bad_event", head=raw[:_SNIFF], code="event_bad_shape")
    return payload


def _finding(code: str) -> Any:
    """The finding for an event's scan-error code, for the audit record."""
    from ..models import Finding

    findings = {
        "event_too_large": Finding("event_too_large"),
        "event_invalid_json": Finding("event_invalid_json"),
        "event_too_deep": Finding("event_too_deep"),
        "event_bad_shape": Finding("event_bad_shape"),
        "event_unknown": Finding("event_unknown"),
        "deadline_exceeded": Finding("deadline_exceeded"),
        "internal_error": Finding("internal_error"),
    }
    return findings[code]


_SNIFF = 1 << 20
_FIELD = re.compile(r'"(hook_event_name|tool_name|toolName)"\s*:\s*"([A-Za-z0-9_:.\-]{1,128})"')


def _sniff(head: bytes) -> dict[str, Any]:
    """The event and tool names an unreadable event seems to carry, to shape the
    placeholder that replaces its output (a built-in tool's shape). Never trusted to
    decide anything."""
    found: dict[str, Any] = {}
    for match in _FIELD.finditer(head.decode("utf-8", "replace")):
        found.setdefault(match.group(1), match.group(2))
    return found


def _process_cwd() -> str | None:
    """The directory the host started the hook in."""
    try:
        return os.getcwd()
    except OSError:
        return None


def _cwd(payload: Mapping[str, Any] | None) -> str | None:
    if payload is None:
        return None
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        return cwd
    roots = payload.get("workspace_roots")
    if isinstance(roots, list) and roots and isinstance(roots[0], str):
        return roots[0]
    return None


def _protected() -> tuple[str, ...]:
    from .. import hooks
    from ..hooks import _selfprotect

    package = os.path.dirname(os.path.dirname(os.path.abspath(hooks.__file__)))
    argv0 = sys.argv[0] if sys.argv else None
    frozen = bool(getattr(sys, "frozen", False))
    return tuple(_selfprotect.binary_paths(argv0, frozen, sys.executable, package))


# An audit record's (decision, outcome, enforced action).
_Record = tuple[Any, str, str | None]


class _Run:
    """One hook invocation: what is known so far, for answering and auditing."""

    def __init__(self, args: _Args) -> None:
        self.args = args
        self.started = time.perf_counter()
        self.responder = _Responder(time.monotonic() + DEADLINE_SECONDS + WRITE_GRACE_SECONDS)
        # Set by the deadline timer once its answer is written and audited, so the main
        # thread never ends the process under it (review nit 4), and exits with its status.
        self.timer_done = threading.Event()
        self.timer_status = 2
        self.module: ModuleType | None = None
        self.payload: dict[str, Any] | None = None
        self.event: str | None = None
        self.policy = args.policy or "agent-default"
        self.audit_enabled = True
        self.last: Mapping[str, Any] = {}
        self.parsed = False
        # The settings last loaded (always in the main thread): those of the directory the
        # host started the hook in, then the payload's project's. The deadline timer only
        # reads this, so it never does I/O (review 3, N4).
        self.settings: Any = None

    def settings_for(self, cwd: str | None) -> Any:
        """The settings for ``cwd``'s project, reusing those already loaded for it.
        ValueError for an unknown --policy, as ``_config.load``."""
        from . import _config

        if self.settings is not None and self.settings.project_root == _config.project_root(cwd):
            return self.settings
        self.settings = _config.load(cwd, self.args.policy)
        return self.settings

    def elapsed_ms(self) -> float:
        return (time.perf_counter() - self.started) * 1000.0

    def hint(self) -> str | None:
        """The event as best known: identified, named by --event, or guessed."""
        if self.event is not None:
            return self.event
        if self.module is None:
            return None
        try:
            found = self.module.hint(self.payload, self.args.event)
            return found if isinstance(found, str) else None
        except Exception:
            return None

    def known(self) -> str | None:
        """The event named by the payload or by --event, never a guess from content: an
        --event that a parsed payload contradicts is not known."""
        if self.event is not None:
            return self.event
        if self.args.event is None or self.module is None:
            return None
        try:
            named = self.module.hint(self.payload, None) if self.parsed else None
            flagged = self.module.hint(self.payload if self.parsed else None, self.args.event)
        except Exception:
            return None
        if named is not None and named != flagged:
            return None
        return flagged if isinstance(flagged, str) else None

    def placeholder(self, message: str) -> Mapping[str, Any]:
        """The host's fail-closed answer for this event: from the payload, else from what
        could be sniffed of it, else the host's minimal block."""
        generic = {"decision": "block", "reason": message}
        if self.module is None:
            return generic
        for payload in (self.payload, None):
            try:
                found = self.module.fail_closed(self.hint(), message, payload)
                from ..hooks import _json

                _json.dumps(found)
                return dict(found)
            except Exception:
                continue
        return generic

    def answer(
        self,
        response: Mapping[str, Any],
        record: _Record | None = None,
        on_fallback: _Record | None = None,
        *,
        timer: bool = False,
    ) -> tuple[bool | None, bool]:
        """Write ``response``, or the placeholder when it cannot be encoded, after its audit
        record: ``record`` (decision, outcome, enforced action), or for the placeholder
        ``on_fallback`` (default: no decision, ``error``, ``block``). Returns (written,
        whether the placeholder replaced it); written is None, with no record written, when
        another thread answers. ``timer``: the deadline timer, which takes the answer over
        from a main thread that claimed it but does not send."""
        from ..hooks import _json

        claimed = self.responder.take_over(CLAIM_WAIT_SECONDS) if timer else self.responder.claim()
        if not claimed:
            return None, False
        try:
            line = _json.dumps(response)
            fallback = False
        except Exception:
            fallback = True
            response = self.placeholder("GuardTrellis could not encode its answer")
            try:
                line = _json.dumps(response)
            except Exception:
                line = '{"decision":"block","reason":"GuardTrellis failed closed"}'
        self.last = response
        if fallback:
            record = on_fallback or (None, "error", "block")
        if record is not None:
            self.audit(*record)
        return self.responder.send(line), fallback

    def status(self, response: Mapping[str, Any]) -> int:
        """Exit 0 when the answer replaces tool output, or a Copilot prompt, of an event named
        by the payload or by --event (hosts read stdout only on exit 0, and there exit 2 does
        not block), else 2. A payload that names another event than --event does not change
        which event the answer is for: the fail-closed answer is --event's (``hint``), as
        install wrote --event and a host runs an entry only for its own event (int-fix 5)."""
        named = self.known() or self.flagged()
        return 0 if named is not None and _replaces_output(self.args.host, named, response) else 2

    def either_event_replaces(self) -> bool:
        """Whether --event or the event the payload names is one whose output an answer
        replaces (the host module's ``REPLACES_OUTPUT``)."""
        replacing: frozenset[str] = getattr(self.module, "REPLACES_OUTPUT", frozenset())
        try:
            named = self.module.hint(self.payload, None) if self.parsed and self.module else None
        except Exception:
            named = None
        return any(event in replacing for event in (self.flagged(), named) if event is not None)

    def flagged(self) -> str | None:
        """The event --event names (as the host module reads it), whatever the payload says."""
        if self.args.event is None or self.module is None:
            return None
        try:
            found = self.module.hint(self.payload if self.parsed else None, self.args.event)
        except Exception:
            return None
        return found if isinstance(found, str) else None

    def fail(self, failure: _Failure) -> int:
        """Answer an event that could not be decided with the host's block."""
        code = failure.code
        decision = None
        if code is not None:
            try:
                decision = self.unread_decision(code, "block")
            except Exception:
                decision = None  # Never in the way of the fail-closed answer.
        what = failure.outcome if code is None else f"{failure.outcome} {code}"
        if isinstance(failure, _Unread) and self.payload is None:
            self.payload = _sniff(failure.head) or None
        either = getattr(self.module, "fail_closed_either", None)
        record: _Record = (decision, failure.outcome, "block")
        if either is not None and self.args.event is not None and self.known() is None:
            # The payload contradicts --event: one answer that denies and replaces, for
            # whichever event it really is. Exit 0 only where one of the two events takes
            # an output replacement (hosts apply it only on exit 0); otherwise exit 2, so
            # hosts that act on exit codes also block (hook-cli.md, Exit codes).
            _stderr(f"{what}; failing closed")
            written, _ = self.answer(either(failure.message, self.payload), record, record)
            if not written:
                return self.unwritten(written)
            return 0 if self.either_event_replaces() else 2
        response = self.placeholder(failure.message)
        _stderr(f"{what}; failing closed")
        written, _ = self.answer(response, record, record)
        return self.status(self.last) if written else self.unwritten(written)

    def scan_error(self, failure: _Failure) -> int:
        """An event not read, not parsed or not of a shape the host module takes
        (``failure.code``): a scan error. Where the policy in force blocks a scan error on
        this event, or that cannot be told, it fails closed (``fail``). Where it does not
        (``audit``), the host gets its warning for the event named by its payload or
        --event, or its plain allow when the event cannot warn or is not known, and the
        exit status is 0. Nothing is sniffed from an unread payload."""
        code = failure.code
        if code is None or self.module is None:
            return self.fail(failure)
        action = self.unread_action()
        if action is None or action in ("block", "redact"):  # The policy blocks scan errors.
            return self.fail(failure)
        from ..hooks._base import Verdict

        verdict = Verdict(action, action, ((code, 1),), classes=(("scan_error", 1),))
        try:
            response = self.module.unchecked(self.known(), verdict)
        except Exception:
            return self.fail(failure)
        outcome = "error" if failure.outcome == "error" else "scan_error"
        _stderr(f"{outcome} {code}; the {self.policy} policy does not block it")
        try:
            decision = self.unread_decision(code, action)
        except Exception:
            decision = None  # Never in the way of the answer.
        written, fallback = self.answer(response, (decision, outcome, None))
        if written is None:
            return self.unwritten(written)  # The deadline answered first.
        if fallback:
            return self.status(self.last) if written else self.unwritten(written)
        if not written:
            _stderr("output_io_error")
            return 2
        return 0

    def unread_action(self) -> str | None:
        """What the policy in force does with a scan error on this event: None when it
        wants it blocked (every policy but ``audit``) or that cannot be told, else its
        action fitted to the host (``warn`` or ``log``). For an event not named, None
        unless no event of the host blocks one. The policy is --policy (or the configured
        one) with the managed, user and project config; the project is the payload's cwd
        as for any event, or for a payload that was not read the directory the host
        started the hook in."""
        host = self.args.host
        assert host is not None
        try:
            if self.parsed:
                settings = self.settings_for(_cwd(self.payload))
            elif self.settings is not None:
                settings = self.settings  # the hook's directory, loaded first
            else:
                settings = self.settings_for(_process_cwd())
            return self.action_for(settings)
        except Exception:
            return None

    def action_for(self, settings: Any) -> str | None:
        """``unread_action`` for loaded ``settings``: the decision table only, no I/O."""
        from .. import policies

        host = self.args.host
        assert host is not None
        try:
            self.policy = settings.policy
            self.audit_enabled = settings.audit_enabled
            rules = (
                settings.config.policy
                if settings.config is not None
                else policies.policy(settings.policy)
            )
            table = policies.load_table()["host_events"][host]
            known = self.known()
            events: list[str] = [known] if known is not None and known in table else list(table)
            wanted = [rules.wanted(table[event]["kind"], "scan_error") for event in events]
            if any(action in ("block", "redact") for action in wanted):
                return None
            # Step 4 of decision-table.md (engine._fit), from the table alone: no engine
            # import, so the deadline timer can ask too.
            fitted = [
                next(
                    (a for a in (want, *policies.DEGRADE[want]) if a in table[event]["can"]),
                    "log",
                )
                for want, event in zip(wanted, events, strict=True)
            ]
            return max(fitted, key=lambda action: policies.SEVERITY[action])
        except Exception:
            return None

    def unread_decision(self, code: str, action: str) -> Any:
        """The audit record's decision for an event's scan error: its code, nothing else."""
        from .. import policies
        from ..models import Decision, DecisionAction

        known = self.known()
        try:
            kind = policies.host_event(self.args.host or "", known or "").kind
        except ValueError:
            kind = "unknown"
        return Decision(
            action=DecisionAction(action),
            wanted=DecisionAction(action),
            policy=self.policy,
            kind=kind,
            findings=(_finding(code),),
            classes=(("scan_error", 1),),
            host=self.args.host,
            event=known,
        )

    def unwritten(self, written: bool | None) -> int:
        """Exit status when this thread's answer did not go out: the deadline answered
        first (None: wait for it to finish its audit, then take its status) or the write
        failed (False: 2, as hosts read a partial answer on exit 0 as the decision)."""
        if written is None:
            if self.timer_done.wait(WRITE_GRACE_SECONDS + 2.0):
                return self.timer_status  # the same status the timer exits with
            return 2
        _stderr("output_io_error")
        return 2

    def audit(self, decision: Any, outcome: str, action: str | None) -> None:
        """The audit record; never raises, so a failing audit (out of memory, say) cannot
        turn an answer already written into an exit the host lets through."""
        try:
            from . import _audit

            _audit.record(
                decision,
                host=self.args.host or "unknown",
                event=self.event or self.hint() or "unknown",
                policy=self.policy,
                duration_ms=self.elapsed_ms(),
                outcome=outcome,
                action=action,
                enabled=self.audit_enabled,
                lock_wait=AUDIT_LOCK_WAIT_SECONDS,
            )
        except Exception:
            _stderr("audit_error")


# Fail-closed answers that replace tool output or a Copilot prompt take effect only with
# exit 0: on exit 2 the hosts ignore stdout, and there exit 2 does not block. So these exit 0 for an
# event named by its payload or by --event; a guessed event keeps exit 2.
_REPLACING_KEYS = (
    "updatedToolOutput",
    "modifiedResult",
    "updated_mcp_tool_output",
    "modifiedTransformedPrompt",
)


def _replaces_output(host: str | None, event: str | None, response: Mapping[str, Any]) -> bool:
    specific = response.get("hookSpecificOutput")
    if isinstance(specific, Mapping) and "updatedToolOutput" in specific:
        return True
    if any(key in response for key in _REPLACING_KEYS):
        return True
    return host == "codex" and event == "PostToolUse" and response.get("decision") == "block"


def _deadline(run: _Run, seconds: float, exit: Callable[[int], Any]) -> threading.Timer:
    def expire() -> None:
        if _expire_unblocked(run, exit):
            return
        failure = _Failure("timeout", "GuardTrellis ran out of time checking this event")
        response = run.placeholder(failure.message)
        try:
            decision = run.unread_decision("deadline_exceeded", "block")
        except Exception:
            decision = None
        record: _Record = (decision, "timeout", "block")
        written, _ = run.answer(response, record, record, timer=True)
        if written is None:
            return
        _stderr("timeout deadline_exceeded; failing closed")
        if not written:
            _stderr("output_io_error")
        run.timer_status = run.status(run.last) if written else 2
        run.timer_done.set()
        exit(run.timer_status)

    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    return timer


def _expire_unblocked(run: _Run, exit: Callable[[int], Any]) -> bool:
    """The deadline under a policy that does not block a scan error (``audit``; review 2,
    N5): the host's warning, or its plain allow, with exit 0 and ``deadline_exceeded``
    on stderr and in the audit log. False, to fail closed as usual, under any other
    policy or when that cannot be told quickly (no engine call is made here)."""
    try:
        # Only settings already in memory: the timer does no I/O (review 3, N4).
        action = None if run.settings is None else run.action_for(run.settings)
        if action is None or action in ("block", "redact") or run.module is None:
            return False
        from ..hooks._base import Verdict

        code = "deadline_exceeded"
        verdict = Verdict(action, action, ((code, 1),), classes=(("scan_error", 1),))
        response = run.module.unchecked(run.known(), verdict)
        decision = run.unread_decision(code, action)
    except Exception:
        return False
    written, _ = run.answer(response, (decision, "timeout", None), timer=True)
    if written is None:
        return True  # The main thread answered first.
    _stderr(f"timeout {code}; the {run.policy} policy does not block it")
    if not written:
        _stderr("output_io_error")
    run.timer_status = 0 if written else 2
    run.timer_done.set()
    exit(run.timer_status)
    return True


def _unblock_guard() -> None:
    """Under install's Copilot guard (``_guard.py``) a shell prints the answer, and a shell
    loses what does not fit in a full non-blocking pipe. The flag belongs to the pipe, not
    the process, so clearing it here lets the shell wait as ``_write_fd`` does."""
    descriptor = os.environ.pop("GUARDTRELLIS_GUARD_STDOUT", "")
    if sys.platform != "win32" and descriptor.isdigit():  # Windows's guard needs no help.
        try:
            os.set_blocking(int(descriptor), True)
        except (OSError, OverflowError, ValueError):
            pass  # Not open.


def main(args: Sequence[str]) -> int:
    _unblock_guard()
    run = _Run(_parse(args))
    failure = _Failure("error")
    try:
        return _main(run)
    except KeyboardInterrupt:
        failure = _Failure("interrupted")
    except Exception:
        failure = _Failure("error", code="internal_error")
    # Answered after the except block, once the exception and its traceback are released:
    # whatever ran out of memory is no longer held (int-fix 1 review, B1). An internal
    # error is a scan error too: blocking policies fail closed, audit warns (int-fix3
    # review 3, N3).
    if failure.code == "internal_error":
        try:
            return run.scan_error(failure)
        except Exception:
            return run.fail(_Failure("error"))
    return run.fail(failure)


def _main(run: _Run) -> int:
    from .. import hooks

    args = run.args
    if args.host is None or args.host not in hooks.HOSTS:
        return run.fail(_Failure("unknown_host", f"GuardTrellis does not know this host; {_USAGE}"))
    run.module = hooks.contract(args.host)
    if args.problem is not None:
        return run.fail(_Failure("error", f"GuardTrellis hook: {args.problem}; {_USAGE}"))
    if args.protocol not in PROTOCOLS:
        from .. import __version__

        wanted = args.protocol or "none"
        if not re.fullmatch(r"[0-9A-Za-z._-]{1,16}", wanted):
            wanted = "another one"  # the flag's value comes from a hook config: never echo it
        # The binary cannot know which release speaks another protocol, but every release
        # lists the protocols it speaks (`guardtrellis version --json`): name the protocol.
        target = (
            f"hook protocol {wanted}" if wanted.isdigit() else "the hook protocol this hook names"
        )
        message = (
            f"GuardTrellis {__version__} speaks hook protocol 1, not {wanted}. Install a "
            f"GuardTrellis version that speaks {target}, or run `guardtrellis install "
            f"{args.host}` to rewrite this hook for version {__version__}."
        )
        # Some answers have no room for a message (Copilot's prompt event drops output), so
        # the version to install is always on stderr too (e2e E4).
        _stderr(message)
        return run.fail(_Failure("unsupported_protocol", message))
    if args.policy is not None:
        from .. import policies

        if args.policy not in policies.policy_names():
            return run.fail(_Failure("unknown_policy", "GuardTrellis does not know this policy"))
    from . import _config

    # Armed before config is read, so a slow config load is inside the budget (Sahil, 12
    # Dec). The timer only reads settings already loaded, never config (review 3, N4).
    timer = _deadline(run, DEADLINE_SECONDS - (time.perf_counter() - run.started), os._exit)
    try:
        try:
            run.settings = _config.load(_process_cwd(), args.policy)
        except Exception:
            run.settings = None
        return _decide(run)
    finally:
        timer.cancel()


def _decide(run: _Run) -> int:
    from ..hooks._base import BadEvent, Context

    module = run.module
    assert module is not None
    try:
        run.payload = _load(_read())
        run.parsed = True
        run.event = module.identify(run.payload, run.args.event)
    except BadEvent as error:
        return run.scan_error(_Failure(error.outcome, code=_SHAPE_CODES.get(error.outcome)))
    except _Failure as failure:
        if failure.code is not None:
            return run.scan_error(failure)
        return run.fail(failure)

    try:
        settings = run.settings_for(_cwd(run.payload))
    except ValueError:
        return run.fail(_Failure("unknown_policy", "GuardTrellis does not know this policy"))
    run.policy = settings.policy
    run.audit_enabled = settings.audit_enabled

    from .. import policies

    assert run.event is not None and run.args.host is not None
    spec = policies.host_event(run.args.host, run.event)
    ctx = Context(
        host=run.args.host,
        event=run.event,
        policy=settings.policy,
        decide_text=settings.decide,
        resolve_classes=settings.resolve,
        cwd=_cwd(run.payload),
        project_root=settings.project_root,
        redact_via=spec.redact_via,
        protected=_protected(),
    )
    try:
        response, verdict = module.handle(ctx, run.payload)
    except BadEvent as error:
        return run.scan_error(_Failure(error.outcome, code=_SHAPE_CODES.get(error.outcome)))
    decision = verdict.decision
    enforced = None
    if decision is None or decision.action.value != verdict.action:
        enforced = verdict.action
    written, fallback = run.answer(response, (decision, "ok", enforced))
    if written is None:
        return run.unwritten(written)  # The deadline answered first.
    if fallback:
        _stderr("error; failing closed")
        return run.status(run.last) if written else run.unwritten(written)
    if not written:
        _stderr("output_io_error")
        return 2
    return 0
