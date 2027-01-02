"""Adapter for WS1.6's ``guardtrellis.config``: the effective config (managed over user over
project, with managed floors) and the engine calls bound to it, so a change to that API is
a one-place edit here.

A valid install without any settings file gets ``load_effective``'s defaults. A broken
configuration subsystem (``guardtrellis.config`` does not import, or has no loader) is not
that: managed restrictions could silently vanish, so every call here raises ``Unavailable``
and its caller fails closed (the hook's block, the editor protocol's ``runtime_error``,
``doctor``'s warning). Locations are never taken from CLI flags.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..models import Decision


class Unavailable(RuntimeError):
    """The configuration subsystem is broken (not a missing settings file)."""


def _module() -> Any:
    try:
        from .. import config
    except Exception:
        raise Unavailable("guardtrellis.config cannot be imported") from None
    if not callable(getattr(config, "load_effective", None)):
        raise Unavailable("guardtrellis.config has no load_effective")
    return config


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
    """The project the config for ``cwd`` would come from (None without one)."""
    return _project_root(_module(), cwd)


def load(cwd: str | None, policy: str | None) -> Settings:
    """The settings for one hook event. ValueError for an unknown ``--policy``;
    ``Unavailable`` when the configuration subsystem is broken; any problem reading a config
    file fails closed inside WS1.6 (``failed_closed``)."""
    from .. import policies

    if policy is not None and policy not in policies.policy_names():
        raise ValueError("Unknown policy")
    module = _module()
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
    """What doctor shows about config (WS1.6's ``explain()``); ``Unavailable`` as ``load``."""
    module = _module()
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
