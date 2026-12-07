"""Helpers shared by the hook, install and CLI tests (fixtures are in conftest.py)."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures" / "hosts"


def load_fixture(relative: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / relative).read_text(encoding="utf-8"))
    return data


def all_fixtures() -> list[Path]:
    return sorted(FIXTURES.glob("*/*.json"))


def audit_log(env: dict[str, str]) -> Path:
    """Where a hook run with ``env`` writes its audit record on this OS (macOS keeps it under
    ~/Library/Logs, not $XDG_STATE_HOME)."""
    from guardtrellis.audit import _store

    return _store._default_path(sys.platform, env, lambda: Path(env["HOME"]))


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


# The agent host CLIs doctor asks for their version (cli/doctor.py, _EXECUTABLES).
HOST_CLIS = ("claude", "codex", "copilot", "cursor")


def host_free_path(stubs: Path, path: str) -> str:
    """``path`` behind a directory of stand-ins for every agent host CLI, each exiting 127
    (doctor reports that as not found). A real host CLI on the machine's PATH must not run
    from a test: it writes its own start-up state into the test's HOME (Copilot unpacks its
    runtime into ~/.cache/copilot), which breaks tests that check doctor writes nothing, and
    makes doctor's answer depend on what the machine has installed. A test that plants its
    own fake CLI puts its directory first."""
    stubs.mkdir(parents=True, exist_ok=True)
    for name in HOST_CLIS:
        if sys.platform == "win32":
            (stubs / f"{name}.cmd").write_text("@exit /b 127\r\n", encoding="utf-8")
        else:
            stub = stubs / name
            stub.write_text("#!/bin/sh\nexit 127\n", encoding="utf-8")
            stub.chmod(0o755)
    return os.pathsep.join([str(stubs), path]) if path else str(stubs)
