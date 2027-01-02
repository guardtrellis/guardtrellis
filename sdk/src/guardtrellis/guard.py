"""Ordered checks and provider-independent, complete-response callback integration."""

from __future__ import annotations

import contextlib
import contextvars
import inspect
import math
import re
from collections.abc import Awaitable, Callable, Iterator, Sequence
from dataclasses import replace
from functools import partial
from typing import TYPE_CHECKING, Protocol, TypeVar, cast

from .models import Action, Check, Finding, Result, RunResult, Stage, Trace, combine_actions

if TYPE_CHECKING:
    # asyncio is imported where it is used: the hook path runs no event loop and must not
    # pay for loading it.
    import asyncio

T = TypeVar("T")
_IDENTIFIER = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,63}\Z")
MAX_FINDINGS = 256
# Past MAX_FINDINGS a scanner reports the first MAX_FINDINGS findings and then this
# position-free marker: the listed findings are real, the rest were not listed.
OVER_CAP = "over_cap"
# The 0.2.1 behaviour past the cap: the listed findings are dropped and the result is ERROR.
FINDING_LIMIT_EXCEEDED = "finding_limit_exceeded"
_CAPPED_FINDINGS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guardtrellis_capped_findings", default=False
)


@contextlib.contextmanager
def capped_findings(enabled: bool = True) -> Iterator[None]:
    """Choose what a built-in scanner returns past MAX_FINDINGS, within this context.

    Enabled: the first MAX_FINDINGS findings plus a position-free OVER_CAP marker, with
    BLOCK for a redaction (unlisted findings cannot be masked) and WARN or BLOCK otherwise;
    Guard then also accepts such a capped result from a custom scanner. Disabled (the
    default for now): Guard and the scanners behave exactly as in 0.2.1, with ERROR and
    FINDING_LIMIT_EXCEEDED past the cap. The engine scans with it enabled; protocol v1 does
    not, for parity with the VS Code runtime. The default flips once the frozen 0.2.1
    evaluations that record the old behaviour are pinned to the legacy-0.2 profile.
    """
    if type(enabled) is not bool:
        raise ValueError("enabled must be a boolean")
    token = _CAPPED_FINDINGS.set(enabled)
    try:
        yield
    finally:
        _CAPPED_FINDINGS.reset(token)


def capped_findings_enabled() -> bool:
    return _CAPPED_FINDINGS.get()


# The masking pass's bound: spans one built-in scanner may list for one window.
MAX_MASKED_FINDINGS = 16384
# Past MAX_MASKED_FINDINGS the masking pass gives up with this code (class scan_error).
MASK_LIMIT_EXCEEDED = "mask_limit_exceeded"
_UNCAPPED_FINDINGS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guardtrellis_uncapped_findings", default=False
)


@contextlib.contextmanager
def uncapped_findings() -> Iterator[None]:
    """Within this context a built-in scanner lists the spans of every finding.

    Only for the engine's masking pass: when a window's capped scan says there were more
    findings than it listed, and the policy would redact them, the engine scans that window
    again in this context to locate and mask every one. Findings come back as spans merged
    per code as they are found (adjacent or overlapping findings of one code are one; the
    invisible scanner matches runs), at most MAX_MASKED_FINDINGS per scan; past that the
    scan answers ERROR with MASK_LIMIT_EXCEEDED, so the work stays bounded and the engine
    fails closed. They are used only for masking: the engine still reports at most
    MAX_FINDINGS. Guard never scans in this context. Only a scanner that sets
    ``lists_every_finding = True`` (of the built-ins, only the invisible-character scanner)
    gets this pass; any other has each window past the cap masked whole.
    """
    token = _UNCAPPED_FINDINGS.set(True)
    try:
        yield
    finally:
        _UNCAPPED_FINDINGS.reset(token)


def uncapped_findings_enabled() -> bool:
    return _UNCAPPED_FINDINGS.get()


def _is_over_cap_marker(finding: object) -> bool:
    return (
        isinstance(finding, Finding)
        and finding.code == OVER_CAP
        and finding.start is None
        and finding.end is None
    )


class Scanner(Protocol):
    """Custom scanners are trusted code; never put content in names or finding codes."""

    @property
    def name(self) -> str: ...

    def scan(self, text: str, *, stage: Stage) -> Check | Awaitable[Check]: ...


def _consume_task(task: asyncio.Future[T]) -> None:
    if not task.cancelled():
        task.exception()


def _discard_worker_result(future: asyncio.Future[T | Awaitable[T]]) -> None:
    if future.cancelled() or future.exception() is not None:
        return
    import asyncio

    value = future.result()
    if inspect.iscoroutine(value):
        value.close()
    elif isinstance(value, asyncio.Future):
        value.cancel()
        if value.done():
            # Completed futures need no scheduling on their possibly closed owner loop.
            _consume_task(value)
        else:
            value.add_done_callback(_consume_task)


async def _invoke(function: Callable[[], T | Awaitable[T]]) -> T:
    import asyncio

    if inspect.iscoroutinefunction(function):
        return await cast(Awaitable[T], function())
    # Copy context like to_thread, but retain the future to dispose of late awaitables.
    # Cancelling a thread's await cannot stop that thread from returning a coroutine.
    worker = asyncio.get_running_loop().run_in_executor(
        None, contextvars.copy_context().run, function
    )
    try:
        value = await asyncio.shield(worker)
    except asyncio.CancelledError:
        worker.add_done_callback(_discard_worker_result)
        raise
    if inspect.isawaitable(value):
        return await value
    return value


async def _bounded(function: Callable[[], T | Awaitable[T]], wait_seconds: float) -> T:
    import asyncio

    task = asyncio.create_task(_invoke(function))
    # Own exception retrieval even if cancellation wins after the task completes.
    task.add_done_callback(_consume_task)
    try:
        # wait_for/timeout can accept late results if user code suppresses cancellation.
        done, _ = await asyncio.wait({task}, timeout=wait_seconds)
        if not done:
            raise TimeoutError
        return task.result()
    finally:
        if not task.done():
            task.cancel()


def _sync_value(value: T | Awaitable[T]) -> T:
    if inspect.isawaitable(value):
        if inspect.iscoroutine(value):
            value.close()
        raise TypeError("Use the asynchronous entry point for awaitable work")
    return value


def _views() -> contextlib.AbstractContextManager[None]:
    """One normalised view per text for the scanners of one run (``shared_views``), or the
    caller's block when one is open: the secret and PII scanners would otherwise build the
    same view twice. A scanner that redacts hands the next one a new text, which gets its
    own view. Imported on use, so a Guard of other scanners never loads the detectors."""
    from ._secret_formats import joined_views

    return joined_views()


def _error(stage: Stage, code: str) -> Result:
    return Result(Action.ERROR, stage, None, (Finding(code, scanner="guard"),))


class _Pipeline:
    def __init__(self, text: str, stage: Stage, max_chars: int):
        self.text = text
        self.stage = stage
        self.max_chars = max_chars
        self.action = Action.ALLOW
        self.revision = 0
        self.findings: list[Finding] = []
        self.trace: list[Trace] = []

    def apply(self, check: Check, name: str, index: int) -> None:
        # Validate a custom scanner's entire response before changing state.
        if not isinstance(check, Check) or not isinstance(check.action, Action):
            raise ValueError("Invalid scanner decision")
        capped = (
            capped_findings_enabled()
            and len(check.findings) == MAX_FINDINGS + 1
            and _is_over_cap_marker(check.findings[-1])
        )
        if (
            len(check.findings) > MAX_FINDINGS + (1 if capped else 0)
            or len(check.edits) > MAX_FINDINGS
        ):
            raise ValueError("Scanner result limit exceeded")
        if capped and check.action == Action.REDACT:
            # Unlisted findings cannot be masked, so a capped redaction would leak them.
            raise ValueError("A capped result cannot redact")
        if check.action == Action.ALLOW and (check.findings or check.edits):
            raise ValueError("Allow cannot contain findings or edits")
        if check.action != Action.ALLOW and not check.findings:
            raise ValueError("Non-allow decisions require a reason")
        if bool(check.edits) != (check.action == Action.REDACT):
            raise ValueError("Only redact decisions may contain edits")
        for finding in check.findings:
            if not isinstance(finding, Finding) or not _IDENTIFIER.fullmatch(finding.code):
                raise ValueError("Invalid finding")
            if finding.start is None and finding.end is None:
                continue
            if (
                type(finding.start) is not int
                or type(finding.end) is not int
                or not 0 <= finding.start < finding.end <= len(self.text)
            ):
                raise ValueError("Invalid finding span")
        previous = 0
        for edit in sorted(check.edits, key=lambda item: item.start):
            if (
                type(edit.start) is not int
                or type(edit.end) is not int
                or not previous <= edit.start < edit.end <= len(self.text)
                or not isinstance(edit.replacement, str)
            ):
                raise ValueError("Invalid edit")
            previous = edit.end
        updated = self.text
        for edit in sorted(check.edits, key=lambda item: item.start, reverse=True):
            updated = updated[: edit.start] + edit.replacement + updated[edit.end :]
            if len(updated) > self.max_chars:
                raise ValueError("Transformed text exceeds limit")
        before = self.revision
        if check.action == Action.REDACT:
            self.revision += 1
        self.findings.extend(
            replace(item, scanner=name, scanner_index=index, revision=before)
            for item in check.findings
        )
        self.trace.append(Trace(name, index, check.action, before, self.revision))
        self.text = updated
        self.action = combine_actions(self.action, check.action)

    def fail(self, name: str, index: int, code: str) -> None:
        self.apply(Check(Action.ERROR, (Finding(code),)), name, index)

    @property
    def stopped(self) -> bool:
        return self.action in (Action.BLOCK, Action.ERROR)

    def result(self) -> Result:
        return Result(
            self.action,
            self.stage,
            None if self.stopped else self.text,
            tuple(self.findings),
            tuple(self.trace),
        )


class Guard:
    """Explicit, ordered stage policies. An unconfigured stage allows bounded text.

    Async timeout is per scanner/callback, not for the complete run. Cancellation
    cannot terminate a worker thread or preempt an event-loop-blocking coroutine.
    Synchronous entry points have no execution deadline.
    """

    def __init__(
        self,
        *,
        input_scanners: Sequence[Scanner] = (),
        output_scanners: Sequence[Scanner] = (),
        retrieval_scanners: Sequence[Scanner] = (),
        tool_scanners: Sequence[Scanner] = (),
        max_chars: int = 100_000,
        timeout_seconds: float = 5.0,
    ):
        if type(max_chars) is not int or max_chars < 1:
            raise ValueError("max_chars must be a positive integer")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive and finite")
        self.max_chars = max_chars
        self.timeout_seconds = timeout_seconds
        self._scanners = {
            Stage.INPUT: tuple(input_scanners),
            Stage.OUTPUT: tuple(output_scanners),
            Stage.RETRIEVAL: tuple(retrieval_scanners),
            Stage.TOOL: tuple(tool_scanners),
        }
        for scanners in self._scanners.values():
            for scanner in scanners:
                if not _IDENTIFIER.fullmatch(scanner.name) or not callable(scanner.scan):
                    raise ValueError("Scanners require a static identifier name and scan method")

    def _prepare(self, text: str, stage: Stage) -> _Pipeline | Result:
        if not isinstance(stage, Stage):
            raise ValueError("stage must be a Stage enum")
        if not isinstance(text, str):
            return _error(stage, "invalid_text_type")
        if len(text) > self.max_chars:
            return _error(stage, "text_limit_exceeded")
        return _Pipeline(text, stage, self.max_chars)

    def scan(self, text: str, *, stage: Stage = Stage.INPUT) -> Result:
        pipeline = self._prepare(text, stage)
        if isinstance(pipeline, Result):
            return pipeline
        with _views():
            for index, scanner in enumerate(self._scanners[stage]):
                try:
                    check = _sync_value(scanner.scan(pipeline.text, stage=stage))
                    pipeline.apply(check, scanner.name, index)
                except Exception:
                    pipeline.fail(scanner.name, index, "scanner_error")
                if pipeline.stopped:
                    break
        return pipeline.result()

    async def ascan(self, text: str, *, stage: Stage = Stage.INPUT) -> Result:
        pipeline = self._prepare(text, stage)
        if isinstance(pipeline, Result):
            return pipeline
        with _views():
            for index, scanner in enumerate(self._scanners[stage]):
                try:
                    check = await _bounded(
                        partial(scanner.scan, pipeline.text, stage=stage), self.timeout_seconds
                    )
                    pipeline.apply(check, scanner.name, index)
                except TimeoutError:
                    pipeline.fail(scanner.name, index, "scanner_timeout")
                except Exception:
                    pipeline.fail(scanner.name, index, "scanner_error")
                if pipeline.stopped:
                    break
        return pipeline.result()

    def run(self, text: str, model: Callable[[str], str]) -> RunResult:
        checked_input = self.scan(text, stage=Stage.INPUT)
        if not checked_input.accepted:
            return RunResult(checked_input.action, checked_input, None)
        try:
            output = _sync_value(model(checked_input.require_text()))
        except Exception:
            checked_output = _error(Stage.OUTPUT, "callback_error")
        else:
            checked_output = self.scan(output, stage=Stage.OUTPUT)
        return RunResult(
            combine_actions(checked_input.action, checked_output.action),
            checked_input,
            checked_output,
        )

    async def arun(self, text: str, model: Callable[[str], str | Awaitable[str]]) -> RunResult:
        checked_input = await self.ascan(text, stage=Stage.INPUT)
        if not checked_input.accepted:
            return RunResult(checked_input.action, checked_input, None)
        try:
            output = await _bounded(
                lambda: model(checked_input.require_text()), self.timeout_seconds
            )
        except TimeoutError:
            checked_output = _error(Stage.OUTPUT, "callback_timeout")
        except Exception:
            checked_output = _error(Stage.OUTPUT, "callback_error")
        else:
            checked_output = await self.ascan(output, stage=Stage.OUTPUT)
        return RunResult(
            combine_actions(checked_input.action, checked_output.action),
            checked_input,
            checked_output,
        )
