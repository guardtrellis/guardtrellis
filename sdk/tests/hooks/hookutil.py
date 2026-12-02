"""Helpers shared by the hook, install and CLI tests (fixtures are in conftest.py)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures" / "hosts"


def load_fixture(relative: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / relative).read_text(encoding="utf-8"))
    return data


def all_fixtures() -> list[Path]:
    return sorted(FIXTURES.glob("*/*.json"))


def hook_args(host: str, event: str | None = None, *extra: str) -> list[str]:
    args = ["hook", host, "--protocol", "1", *extra]
    if event is not None:
        args += ["--event", event]
    return args


class Streams:
    def __init__(self, data: bytes):
        self.stdin = io.BytesIO(data)
        self.stdout = io.BytesIO()
        self.stderr = io.BytesIO()

    def output(self) -> Any:
        lines = self.stdout.getvalue().decode().splitlines()
        assert len(lines) == 1, lines
        return json.loads(lines[0])
