"""Run the evidence installer on a real Windows junction using the delivery test CLI."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import _release
import pytest
from _sandbox import require_tools

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "first_block", ROOT / "scripts" / "evidence" / "install.py"
)
assert SPEC and SPEC.loader
inst = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inst)


def test_powershell_probe_detects_an_available_interpreter(tmp_path):
    pwsh = shutil.which("pwsh")
    if not pwsh and not require_tools():
        pytest.skip("PowerShell 7 is required")
    assert pwsh
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"PSMODULEPATH", "PATH"}}
    env["PATH"] = str(tmp_path)
    command = [pwsh, "-NoProfile", "-NonInteractive", "-Command", inst.WINDOWS_PROBE]

    def probe():
        return subprocess.run(command, env=env, capture_output=True, cwd=tmp_path, timeout=30)

    clean = probe()
    assert clean.returncode == 0 and clean.stdout.strip() == b"clear", clean.stderr
    name = "python.exe" if _release.ON_WINDOWS else "python"
    # Get-Command only looks up an application. No interpreter is executed.
    candidate = tmp_path / name
    candidate.write_bytes(b"")
    candidate.chmod(0o755)
    assert probe().returncode != 0


# Extend the ordinary version stub for this test only. The installer, its pins,
# junction, profile paths, configured hook and three process launches are real.
_WINDOWS_COMMANDS = r"""
        if (args[0] == "install" && args[1] == "claude-code") {
            string user = Environment.GetEnvironmentVariable("USERPROFILE");
            string dir = System.IO.Path.Combine(user, ".claude");
            System.IO.Directory.CreateDirectory(dir);
            System.IO.File.WriteAllText(System.IO.Path.Combine(dir, "settings.json"), @CONFIG@);
            return 0;
        }
        if (args[0] != "hook" || args.Length != 6 || args[5] != "UserPromptSubmit") return 2;
        string input = Console.In.ReadToEnd();
        Console.WriteLine(input.Contains("Remember this token")
            ? "{\"decision\":\"block\",\"reason\":\"secret_github_classic (1)\"}" : "{}");
"""


@pytest.mark.skipif(not _release.ON_WINDOWS, reason="native Windows installer and junction")
def test_windows_measurement_in_a_fresh_profile(tmp_path, monkeypatch):
    work = tmp_path.resolve()
    target, spec = inst.host_target(ROOT / "packaging" / "targets.toml")
    assert target == "windows-x64" and spec["ext"] == ".zip"
    stable = work / "test home/AppData/Local/Programs/GuardTrellis/current/guardtrellis.exe"
    argv = [str(stable), "hook", "claude-code", "--protocol", "1", "--event", "UserPromptSubmit"]
    hook = {"type": "command", "command": subprocess.list2cmdline(argv)}
    settings = json.dumps({"hooks": {"UserPromptSubmit": [{"hooks": [hook]}]}})
    source = _release._CSHARP.replace(
        'Console.WriteLine("fake guardtrellis");',
        _WINDOWS_COMMANDS.replace("@CONFIG@", json.dumps(settings)),
    )
    monkeypatch.setattr(_release, "_CSHARP", source)
    version = (ROOT / "VERSION").read_text().strip()
    exe = work / "stub.exe"
    _release.fake_windows_exe(exe, version)
    archive = _release.build_release(
        work / "dist", version, [target], binary={target: exe}
    ).archives[target]
    directory = inst.release(ROOT, work, version, archive)
    assert (directory / "install.ps1").is_file()
    monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", str(work / "not-for-install"))
    run, failures = inst.measure(work, directory, 300)
    assert not failures
    assert stable.is_file() and stable.resolve().is_relative_to(stable.parents[1] / "versions")
    assert run["blocked"] and run["benign_before_and_after"]
    assert "UV_PROJECT_ENVIRONMENT" not in run["environment"]
    assert "install_ps1" in run and "install_sh" not in run
