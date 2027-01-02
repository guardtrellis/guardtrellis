"""Adapter for WS1.7's ``guardtrellis.audit``: one record per hook event, codes and counts
only. A change to that API is a one-place edit here.

While ``guardtrellis.audit`` has no ``record`` (WS1.7 not merged) nothing is written.
Auditing never changes a decision and never raises.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..models import Decision


def _module() -> Any | None:
    try:
        from .. import audit
    except ImportError:
        return None
    return audit if hasattr(audit, "record") else None


def available() -> bool:
    return _module() is not None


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
    lock_wait: float | None = None,
) -> bool:
    """Append one audit record; False when it was not written. Never raises.
    ``lock_wait``: the most it waits for the log's lock (``audit.record``)."""
    module = _module()
    if module is None:
        return False
    try:
        return bool(
            module.record(
                decision,
                host=host,
                event=event,
                policy=policy,
                duration_ms=duration_ms,
                outcome=outcome,
                action=action,
                enabled=enabled,
                lock_wait=lock_wait,
            )
        )
    except Exception:
        return False


def summary(n: int = 20) -> dict[str, Any] | None:
    """The log's path, action counts and last records for doctor, or None without WS1.7."""
    module = _module()
    if module is None:
        return None
    try:
        return {
            "path": str(module.default_path()),
            "counts": dict(module.counts_by_action()),
            "last": len(module.last_records(n)),
        }
    except Exception:
        return None
