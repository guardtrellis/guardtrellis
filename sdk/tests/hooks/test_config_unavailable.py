"""A broken configuration subsystem fails closed (Sahil P1, 12 Dec): it is not "no
settings file". An import failure or a missing loader used to fall back to ordinary
settings, so managed restrictions could silently vanish."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hookutil import load_fixture

import guardtrellis
from guardtrellis.cli import _config, doctor
from guardtrellis.cli._hostconfig import Locations

# Run before the command: the config package fails to import, or imports without a loader.
BREAK = {
    "import": "import sys\nsys.modules['guardtrellis.config'] = None\n",
    "loader": "import guardtrellis.config as c\ndel c.load_effective\n",
}
RUN = "from guardtrellis.cli import main\nsys.exit(main(sys.argv[1:]))\n"


def _run(env: dict[str, str], cwd: Path, broken: str | None, args: list[str], data: bytes):
    script = "import sys\n" + (BREAK[broken] if broken else "") + RUN
    return subprocess.run(
        [sys.executable, "-c", script, *args],
        input=data,
        capture_output=True,
        env=env,
        cwd=cwd,
        timeout=60,
    )


def _pre_tool_use(cwd: Path) -> bytes:
    payload: dict[str, Any] = load_fixture("claude-code/PreToolUse.json")["payload"]
    return json.dumps({**payload, "cwd": str(cwd)}).encode()


def _denied(stdout: bytes) -> bool:
    out = json.loads(stdout)
    return bool(out.get("hookSpecificOutput", {}).get("permissionDecision") == "deny")


HOOK = ["hook", "claude-code", "--protocol", "1", "--event", "PreToolUse"]


def test_a_valid_install_without_settings_files_decides_normally(env, tmp_path):
    proc = _run(env, tmp_path, None, HOOK, _pre_tool_use(tmp_path))
    assert proc.returncode == 0
    assert not _denied(proc.stdout)


@pytest.mark.parametrize("broken", sorted(BREAK))
@pytest.mark.parametrize("policy", [[], ["--policy", "audit"]])
def test_the_hook_blocks_when_the_config_subsystem_is_broken(env, tmp_path, broken, policy):
    # Even --policy audit: a managed config the hook cannot read might forbid it.
    proc = _run(env, tmp_path, broken, [*HOOK, *policy], _pre_tool_use(tmp_path))
    assert proc.returncode == 2
    assert _denied(proc.stdout)
    assert b"failing closed" in proc.stderr


@pytest.mark.parametrize("broken", sorted(BREAK))
def test_the_editor_protocol_answers_an_error_without_text(env, tmp_path, broken):
    request = {
        "text": "plain text",
        "stage": "input",
        "profile": "secrets",
        "formattedPhones": False,
        "connectionStrings": False,
        "stripeKeys": False,
        "literals": [],
    }
    proc = _run(env, tmp_path, broken, ["check", "--protocol", "1"], json.dumps(request).encode())
    response = json.loads(proc.stdout)
    assert response["action"] == "error"
    assert [item["code"] for item in response["findings"]] == ["runtime_error"]
    assert "text" not in response


def _break_import(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "guardtrellis.config", None)
    monkeypatch.delattr(guardtrellis, "config", raising=False)


def test_load_raises_instead_of_falling_back(monkeypatch, isolate, tmp_path):
    assert _config.load(str(tmp_path), None).config is not None  # the defaults, no file
    _break_import(monkeypatch)
    with pytest.raises(_config.Unavailable):
        _config.load(str(tmp_path), None)


def test_load_raises_without_a_loader(monkeypatch, isolate, tmp_path):
    from guardtrellis import config

    monkeypatch.delattr(config, "load_effective")
    with pytest.raises(_config.Unavailable):
        _config.load(str(tmp_path), "secrets")


def test_doctor_reports_a_broken_config_subsystem(monkeypatch, isolate, tmp_path):
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    loc = Locations(Path(isolate["HOME"]), project, "linux", tmp_path / "root")
    _break_import(monkeypatch)
    found, _ = doctor.run((), loc=loc, runner=lambda argv: None)
    config = {check.name: check for check in found}["config"]
    assert not config.ok and not config.info
    assert "configuration subsystem is broken" in config.message
    assert config.fix == "reinstall GuardTrellis"
