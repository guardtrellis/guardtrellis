"""Adapter for WS1.6's ``guardtrellis.config``: the effective config (managed over user over
project, with managed floors) and the engine calls bound to it, so a change to that API is
a one-place edit here.

While ``guardtrellis.config`` has no ``load_effective`` (WS1.6 not merged), the policy is
``--policy`` or ``agent-default`` and the engine is called without a config, exactly as the
engine behaves when no config file exists. Locations are never taken from CLI flags.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..models import Decision


def _module() -> Any | None:
    try:
        from .. import config
    except ImportError:
        return None
    return config if hasattr(config, "load_effective") else None


@dataclass(frozen=True)
class Settings:
    """The policy in force and the engine calls for one event."""

    policy: str
    config: Any = None
    audit_enabled: bool = True
    project_root: str | None = None
    failed_closed: bool = False

    def decide(self, text: str, *, host: str, event: str, file_path: str | None = None) -> Decision:
        from .. import engine

        if self.config is None:
            return engine.decide(text, policy=self.policy, host=host, event=event)
        options: dict[str, Any] = {"config": self.config, "origin": "hook"}
        if file_path is not None and os.path.isabs(file_path):
            # Path excludes apply to reads of absolute paths only; anything else is scanned.
            options["file_path"] = file_path
        decide: Any = engine.decide
        result: Decision = decide(text, host=host, event=event, **options)
        return result

    def resolve(self, classes: Sequence[str], *, host: str, event: str) -> str:
        from .. import engine

        if self.config is None:
            action = engine.resolve_action(
                policy=self.policy, classes=list(classes), host=host, event=event
            )
        else:
            resolve: Any = engine.resolve_action
            action = resolve(config=self.config, classes=list(classes), host=host, event=event)
        return str(action.value)


def _project_root(module: Any, cwd: str | None) -> str | None:
    if not cwd or not os.path.isabs(cwd):
        return None
    try:
        root = module.find_project_root(cwd)
    except Exception:
        return None
    return None if root is None else str(root)


def project_root(cwd: str | None) -> str | None:
    """The project the config for ``cwd`` would come from (None without one or WS1.6)."""
    module = _module()
    return None if module is None else _project_root(module, cwd)


def load(cwd: str | None, policy: str | None) -> Settings:
    """The settings for one hook event. ValueError for an unknown ``--policy``; any other
    problem reading config fails closed inside WS1.6 (``failed_closed``), never here."""
    from .. import policies

    if policy is not None and policy not in policies.policy_names():
        raise ValueError("Unknown policy")
    module = _module()
    if module is None:
        return Settings(policy or policies.DEFAULT_POLICY)
    root = _project_root(module, cwd)
    effective = module.load_effective(root, policy=policy)
    return Settings(
        policy=str(effective.policy.name),
        config=effective,
        audit_enabled=bool(getattr(effective, "audit_enabled", True)),
        project_root=root,
        failed_closed=bool(getattr(effective, "failed_closed", False)),
    )


def explain(cwd: str | None) -> dict[str, Any] | None:
    """What doctor shows about config (WS1.6's ``explain()``), or None without WS1.6."""
    module = _module()
    if module is None:
        return None
    effective = module.load_effective(_project_root(module, cwd))
    result: dict[str, Any] = effective.explain()
    return result


def fingerprint_api() -> tuple[Any, Any, type[BaseException]] | None:
    """WS1.6's ``(read_value, fingerprint, FingerprintError)``, or None without it."""
    try:
        from ..config import (
            FingerprintError,
            fingerprint,
            read_value,
        )
    except ImportError:
        return None
    return read_value, fingerprint, FingerprintError
