"""Fixtures for the delivery tests (WS1.5)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _guard import isolated_environment, system_guard  # noqa: E402,F401  (session fixtures)
from _release import ON_WINDOWS  # noqa: E402
from _sandbox import FAKE_LDD, SYSTEM_TOOLS, Sandbox  # noqa: E402


@pytest.fixture
def sandbox(tmp_path: Path) -> Sandbox:
    if ON_WINDOWS:
        pytest.skip("install.sh is for macOS and Linux")
    box = Sandbox(
        root=tmp_path,
        bin=tmp_path / "bin",
        home=tmp_path / "home",
        tmp=tmp_path / "tmp",
        logs=tmp_path / "logs",
    )
    for directory in (box.bin, box.home, box.tmp, box.logs):
        directory.mkdir()
    for tool in SYSTEM_TOOLS:
        box.link(tool)
    box.fake("ldd", FAKE_LDD)
    return box


@pytest.fixture(scope="session")
def schema_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Where pinned published schemas are fetched to: the session's temp dir, not the repo."""
    return tmp_path_factory.mktemp("schemas")
