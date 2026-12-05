"""The end-to-end suite's harness: sandboxes, the spec oracle, canaries, leak search and
reports. Black-box by design: nothing here imports the SDK (``guardtrellis``); a guard in
``e2e/conftest.py`` fails the run if anything tries."""

from __future__ import annotations

from pathlib import Path

E2E_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = E2E_ROOT.parent
SPEC_DIR = REPO_ROOT / "docs" / "spec"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "hosts"

__all__ = ["E2E_ROOT", "FIXTURES_DIR", "REPO_ROOT", "SPEC_DIR"]
