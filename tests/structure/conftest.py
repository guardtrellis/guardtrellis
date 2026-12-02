"""Shared helpers for the structure guards' tests (WS1.4a).

Each guard is proved by planting a violation in a temporary tree and asserting that the
guard fails on it. Tests that need a tool the plain `python3 -m pytest` run may lack
(import-linter, the pinned actionlint download) skip there, and fail instead when
GT_REQUIRE_SPEC is set, as it is in CI, so a guard can never be skipped silently.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
SDK_SRC = ROOT / "sdk" / "src" / "guardtrellis"
REQUIRED = bool(os.environ.get("GT_REQUIRE_SPEC"))


def load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"gt_{name}", ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def skip_or_fail(reason: str) -> None:
    """Skip locally; in CI (GT_REQUIRE_SPEC set) a missing tool is a failure."""
    if REQUIRED:
        pytest.fail(f"{reason} (GT_REQUIRE_SPEC is set, so this cannot be skipped)")
    pytest.skip(reason)


@pytest.fixture(scope="session")
def dup() -> ModuleType:
    return load_script("check_duplication")


@pytest.fixture(scope="session")
def counts() -> ModuleType:
    return load_script("check_test_counts")


@pytest.fixture(scope="session")
def workflows() -> ModuleType:
    return load_script("check_workflows")


@pytest.fixture(scope="session")
def version() -> ModuleType:
    return load_script("check_version")
