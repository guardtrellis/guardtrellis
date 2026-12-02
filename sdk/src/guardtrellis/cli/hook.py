"""``guardtrellis hook HOST --protocol 1 [--policy NAME] [--event NAME]``: answer one agent
host hook event (docs/spec/hook-cli.md).

One JSON event in on stdin (at most 16 MiB), one JSON object out on stdout in the host's own
format, and nothing else on stdout. Exit 0 whenever a decision was written. When no
decision can be made (unreadable or oversized stdin, invalid JSON, a wrong shape, an
unknown host, event or policy, an unsupported protocol, an internal error or the internal
deadline) the host's block or deny response is written where the event allows one, and the
exit status is 2, so hosts that act on exit codes block too. The exception is an answer
that replaces tool output (``updatedToolOutput``, ``modifiedResult``,
``updated_mcp_tool_output``, Codex's post-tool block): hosts read stdout only on exit 0,
and after a tool ran exit 2 does not block, so that answer exits 0. Diagnostics go to
stderr and name only the kind of failure, never event text.

The event is read and parsed before anything heavy is imported. The internal deadline
(``DEADLINE_SECONDS``) is shorter than every timeout ``guardtrellis install`` writes, so a
slow scan fails closed here instead of timing out on a host where a timeout lets the call
through (Copilot).
"""

from __future__ import annotations

import json
import os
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
    """No decision: ``outcome`` is the audit outcome, ``message`` what the host shows."""

    def __init__(self, outcome: str, message: str | None = None):
        super().__init__(outcome)
        self.outcome = outcome
        self.message = message or f"GuardTrellis could not check this event ({outcome})"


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


class _Responder:
    """Writes exactly one response, from the main thread or the deadline timer."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sent = False

    def send(self, response: Mapping[str, Any]) -> bool | None:
        """True when written, False when writing failed, None when already answered."""
        line = json.dumps(response, ensure_ascii=True, separators=(",", ":")) + "\n"
        with self.lock:
            if self.sent:
                return None
            self.sent = True
            try:
                stdout = sys.stdout.buffer
                stdout.write(line.encode("ascii"))
                stdout.flush()
            except Exception:
                return False
            return True


def _stderr(message: str) -> None:
    try:
        sys.stderr.write(f"guardtrellis: {message}\n")
        sys.stderr.flush()
    except Exception:
        pass


def _read() -> bytes:
    stdin = sys.stdin
    try:
        if stdin is None or stdin.isatty():
            raise _Failure("bad_event", "GuardTrellis got no event on stdin")
        raw = stdin.buffer.read(MAX_EVENT_BYTES + 1)
    except _Failure:
        raise
    except Exception:
        raise _Failure("bad_event") from None
    if not isinstance(raw, bytes):
        raise _Failure("bad_event")
    if len(raw) > MAX_EVENT_BYTES:
        raise _Failure("too_large", "GuardTrellis did not read this event: it is over 16 MiB")
    return raw


def _reject_constant(_: str) -> Any:
    raise ValueError("non-finite number")


def _load(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.removeprefix(_BOM).decode("utf-8")
        payload = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise _Failure("bad_event") from None
    if not isinstance(payload, dict):
        raise _Failure("bad_event")
    return payload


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


class _Run:
    """One hook invocation: what is known so far, for answering and auditing."""

    def __init__(self, args: _Args) -> None:
        self.args = args
        self.started = time.perf_counter()
        self.responder = _Responder()
        self.module: ModuleType | None = None
        self.payload: dict[str, Any] | None = None
        self.event: str | None = None
        self.policy = args.policy or "agent-default"
        self.audit_enabled = True

    def elapsed_ms(self) -> float:
        return (time.perf_counter() - self.started) * 1000.0

    def hint(self) -> str | None:
        if self.event is not None:
            return self.event
        if self.module is None:
            return None
        try:
            found = self.module.hint(self.payload, self.args.event)
            return found if isinstance(found, str) else None
        except Exception:
            return None

    def fail(self, failure: _Failure) -> int:
        """Answer an event that could not be decided: the host's block, exit 2."""
        response: Mapping[str, Any]
        if self.module is None:
            response = {"decision": "block", "reason": failure.message}
        else:
            try:
                response = self.module.fail_closed(self.hint(), failure.message, self.payload)
            except Exception:
                response = {"decision": "block", "reason": failure.message}
        _stderr(f"{failure.outcome}; failing closed")
        self.responder.send(response)
        self.audit(None, failure.outcome, "block")
        replaced = self.event is not None and _replaces_output(self.args.host, self.event, response)
        return 0 if replaced else 2

    def audit(self, decision: Any, outcome: str, action: str | None) -> None:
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
        )


# Fail-closed answers that replace tool output take effect only with exit 0: on exit 2 the
# hosts ignore stdout, and after a tool ran exit 2 does not block. So these exit 0, but only
# for an event that was identified; a guessed event keeps exit 2.
_REPLACING_KEYS = ("updatedToolOutput", "modifiedResult", "updated_mcp_tool_output")


def _replaces_output(host: str | None, event: str | None, response: Mapping[str, Any]) -> bool:
    specific = response.get("hookSpecificOutput")
    if isinstance(specific, Mapping) and "updatedToolOutput" in specific:
        return True
    if any(key in response for key in _REPLACING_KEYS):
        return True
    return host == "codex" and event == "PostToolUse" and response.get("decision") == "block"


def _deadline(run: _Run, seconds: float, exit: Callable[[int], Any]) -> threading.Timer:
    def expire() -> None:
        failure = _Failure("timeout", "GuardTrellis ran out of time checking this event")
        response: Mapping[str, Any] = {"decision": "block", "reason": failure.message}
        if run.module is not None:
            try:
                response = run.module.fail_closed(run.hint(), failure.message, run.payload)
            except Exception:
                pass
        if run.responder.send(response) is None:
            return
        _stderr("timeout; failing closed")
        run.audit(None, "timeout", "block")
        replaced = run.event is not None and _replaces_output(run.args.host, run.event, response)
        exit(0 if replaced else 2)

    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    return timer


def main(args: Sequence[str]) -> int:
    run = _Run(_parse(args))
    try:
        return _main(run)
    except KeyboardInterrupt:
        return run.fail(_Failure("interrupted"))
    except Exception:
        return run.fail(_Failure("error"))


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
        return run.fail(
            _Failure(
                "unsupported_protocol",
                f"GuardTrellis {__version__} speaks hook protocol 1, not {wanted}. Install the "
                f"GuardTrellis version this hook was written for, then run "
                f"`guardtrellis install {args.host}`.",
            )
        )
    if args.policy is not None:
        from .. import policies

        if args.policy not in policies.policy_names():
            return run.fail(_Failure("unknown_policy", "GuardTrellis does not know this policy"))
    timer = _deadline(run, DEADLINE_SECONDS, os._exit)
    try:
        return _decide(run)
    finally:
        timer.cancel()


def _decide(run: _Run) -> int:
    from ..hooks._base import BadEvent, Context

    module = run.module
    assert module is not None
    try:
        run.payload = _load(_read())
        run.event = module.identify(run.payload, run.args.event)
    except BadEvent as error:
        return run.fail(_Failure(error.outcome))
    except _Failure as failure:
        return run.fail(failure)

    from . import _config

    try:
        settings = _config.load(_cwd(run.payload), run.args.policy)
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
        return run.fail(_Failure(error.outcome))
    written = run.responder.send(response)
    if written is None:
        return 2  # The deadline answered first.
    decision = verdict.decision
    enforced = None
    if decision is None or decision.action.value != verdict.action:
        enforced = verdict.action
    run.audit(decision, "ok", enforced)
    if not written:
        _stderr("output_io_error")
        return 2
    return 0
