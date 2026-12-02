"""Adapter for WS1.5's ``guardtrellis.delivery`` (binary path, SHA-256, version and
attestation), so a change to its API is a one-place edit here.

While the module is absent every answer is "unknown" and nothing fails because of it.
"""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass
from typing import Any

# (sys.platform, machine) -> release target, as packaging/targets.toml names them.
_TARGETS = {
    ("darwin", "arm64"): "darwin-arm64",
    ("darwin", "x86_64"): "darwin-x64",
    ("linux", "x86_64"): "linux-x64",
    ("linux", "amd64"): "linux-x64",
    ("linux", "aarch64"): "linux-arm64",
    ("linux", "arm64"): "linux-arm64",
    ("win32", "amd64"): "windows-x64",
    ("win32", "x64"): "windows-x64",
}


def _module() -> Any | None:
    try:
        from .. import delivery  # type: ignore[attr-defined]
    except ImportError:
        return None
    return delivery


def target() -> str:
    """The release target name of this machine, or ``<platform>-<machine>`` when unlisted."""
    module = _module()
    if module is not None:
        try:
            found = module.current_target()
            if isinstance(found, str):
                return found
        except Exception:
            pass
    machine = platform.machine().lower()
    return _TARGETS.get((sys.platform, machine), f"{sys.platform}-{machine or 'unknown'}")


@dataclass(frozen=True)
class Check:
    """One doctor line about the binary."""

    name: str
    ok: bool
    message: str
    fix: str | None = None
    info: bool = False


def binary_checks(*, verify_attestation: bool = False) -> tuple[list[Check], dict[str, Any] | None]:
    """WS1.5's ``binary`` and ``attestation`` doctor lines and ``binary_info().to_dict()``,
    or an "unknown" line and None while the module is absent."""
    module = _module()
    unknown = [
        Check("binary", True, "path, SHA-256 and attestation unknown in this build", info=True)
    ]
    if module is None:
        return unknown, None
    try:
        info = module.binary_info(verify_attestation=verify_attestation)
        checks = [
            Check(str(item.name), bool(item.ok), str(item.message), item.fix)
            for item in module.doctor_checks(info)
        ]
        data = info.to_dict()
        return checks, data if isinstance(data, dict) else None
    except Exception:
        return [Check("binary", True, "path, SHA-256 and attestation unknown", info=True)], None
