"""Helpers the arms' tests share. A module of its own rather than ``conftest``: tests/arms
and tests/delivery both have a conftest.py, and ``from conftest import`` takes whichever
pytest loaded first when the suites run together."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

REQUIRED = bool(os.environ.get("GT_REQUIRE_SPEC"))
# Read at import, before any test points HOME elsewhere (conftest imports this module first).
TOOLS_DIR = Path(
    os.environ.get("GT_TOOLS_DIR") or Path.home() / ".cache" / "guardtrellis-tools"
).absolute()


def skip_or_fail(reason: str) -> None:
    if REQUIRED:
        pytest.fail(f"{reason} (GT_REQUIRE_SPEC is set, so this cannot be skipped)")
    pytest.skip(reason)
