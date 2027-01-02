"""Fixtures for the structure guards' tests (WS1.4a).

Each guard is proved by planting a violation in a temporary tree and asserting that the
guard fails on it. Tests that need a tool the plain `python3 -m pytest` run may lack
(import-linter, PyYAML, the pinned actionlint download) skip there, and fail instead when
GT_REQUIRE_SPEC is set, as it is in CI, so a guard can never be skipped silently.
Helpers live in gt_structure_helpers.
"""

from __future__ import annotations

from types import ModuleType

import pytest
from gt_structure_helpers import load_script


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
