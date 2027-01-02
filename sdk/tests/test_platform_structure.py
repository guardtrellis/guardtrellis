"""The module layout the platform workstreams build on (WS1.0b)."""

from __future__ import annotations

import importlib

import pytest

NEW_MODULES = [
    "guardtrellis.engine",
    "guardtrellis.policies",
    "guardtrellis.protocol",
    "guardtrellis.detectors",
    "guardtrellis.hooks",
    "guardtrellis.cli",
    "guardtrellis.config",
    "guardtrellis.audit",
    "guardtrellis.testing",
]


@pytest.mark.parametrize("name", NEW_MODULES)
def test_platform_module_imports(name: str) -> None:
    module = importlib.import_module(name)
    assert module.__doc__, f"{name} must say what it is for and which workstream owns it"


def test_console_script_still_serves_check() -> None:
    from guardtrellis import _cli

    assert callable(_cli.main)
