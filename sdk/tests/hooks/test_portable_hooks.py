"""``install copilot --scope project --portable``: a project file collaborators and the
cloud agent share names no user, home folder or machine path. Its commands run delivery's
stable path as each shell expands it; upgrade keeps them portable, doctor checks the path
they lead to for this user, and uninstall removes the file as usual.

Every test writes under tmp_path only.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from guardtrellis.cli import _guard, doctor
from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import install as ins
from guardtrellis.cli._hostconfig import Locations, Refused

BINARY = ["/opt/somebody/gt/bin/guardtrellis"]


@pytest.fixture
def loc(tmp_path: Path, isolate: dict[str, str]) -> Locations:
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    return Locations(
        home=Path(isolate["HOME"]),
        project=project,
        platform="linux",
        managed_root=tmp_path / "root",
        admin_uid=os.getuid() if hasattr(os, "getuid") else 0,
    )


@pytest.fixture
def state(tmp_path: Path) -> Path:
    return tmp_path / "state"


def put(loc: Locations, state: Path, **kw: Any) -> list[ins.Change]:
    return ins.install(
        "copilot",
        kw.pop("scope", "project"),
        loc=loc,
        state=state,
        binary=kw.pop("binary", BINARY),
        out=lambda _: None,
        **kw,
    )


def hooks_file(loc: Locations) -> Path:
    return loc.project / ".github" / "hooks" / "guardtrellis.json"


def commands(loc: Locations) -> list[tuple[str, str]]:
    data = json.loads(hooks_file(loc).read_text(encoding="utf-8"))
    return [
        (entry["bash"], entry["powershell"]) for items in data["hooks"].values() for entry in items
    ]


def test_portable_commands_name_no_user_or_machine_path(loc, state):
    put(loc, state, portable=True)
    text = hooks_file(loc).read_text(encoding="utf-8")
    for leaked in (BINARY[0], str(loc.home), str(loc.project), os.path.basename(str(loc.home))):
        assert leaked not in text
    for event, (bash, powershell) in zip(hc.EVENTS["copilot"], commands(loc), strict=True):
        assert bash == _guard.sh(event) + (
            'case "${XDG_DATA_HOME-}" in /*) d=$XDG_DATA_HOME ;; "") case "${HOME-}" in '
            "/*) d=$HOME/.local/share ;; *) g ;; esac ;; *) g ;; esac; "
            'g "$d/guardtrellis/bin/guardtrellis" '
            f"hook copilot --protocol 1 --event {event}"
        )
        assert powershell == _guard.powershell(event) + (
            "if ($env:LOCALAPPDATA -notmatch '^([A-Za-z]:\\\\|\\\\\\\\[^\\\\])') { g }; "
            'g "$env:LOCALAPPDATA\\Programs\\GuardTrellis\\current\\guardtrellis.exe" '
            f"'hook' 'copilot' '--protocol' '1' '--event' '{event}'"
        )


def test_without_portable_the_project_file_names_this_binary(loc, state):
    put(loc, state)
    assert all(_guard.unguarded(bash).startswith(BINARY[0]) for bash, _ in commands(loc))


@pytest.mark.parametrize(("host", "scope"), [("copilot", "user"), ("cursor", "project")])
def test_portable_is_only_for_the_shared_copilot_project_file(loc, state, host, scope):
    with pytest.raises(Refused, match="--portable"):
        ins.install(
            host, scope, loc=loc, state=state, binary=BINARY, out=lambda _: None, portable=True
        )


@pytest.mark.skipif(shutil.which("bash") is None or sys.platform == "win32", reason="needs bash")
@pytest.mark.parametrize("xdg", [True, False])
def test_bash_expands_the_portable_command_to_this_users_stable_path(loc, state, tmp_path, xdg):
    put(loc, state, portable=True)
    home = tmp_path / "collaborator"
    data = tmp_path / "data" if xdg else home / ".local" / "share"
    stable = data / "guardtrellis" / "bin" / "guardtrellis"
    stable.parent.mkdir(parents=True)
    stable.write_text('#!/bin/sh\nprintf \'{"argv": "%s"}\' "$*"\n', encoding="utf-8")
    stable.chmod(0o755)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home)}
    if xdg:
        env["XDG_DATA_HOME"] = str(data)
    bash, _ = commands(loc)[0]
    proc = subprocess.run(["bash", "-c", bash], env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    argv = json.loads(proc.stdout)["argv"]
    assert argv == "hook copilot --protocol 1 --event userPromptTransformed"


@pytest.mark.skipif(shutil.which("bash") is None or sys.platform == "win32", reason="needs bash")
@pytest.mark.parametrize(
    "odd",
    [
        {"XDG_DATA_HOME": "rel"},  # relative: would run a binary inside the repository
        {"XDG_DATA_HOME": "./rel"},
        {"HOME": "rel-home"},  # no XDG_DATA_HOME and a relative HOME
        {},  # neither HOME nor XDG_DATA_HOME
    ],
)
def test_the_portable_bash_command_fails_closed_in_an_odd_environment(loc, state, tmp_path, odd):
    """Review 2, N1: never resolve into the repository (the working directory)."""
    put(loc, state, portable=True)
    repo = loc.project
    for planted in (
        repo / "rel" / "guardtrellis" / "bin" / "guardtrellis",
        repo / "rel-home" / ".local" / "share" / "guardtrellis" / "bin" / "guardtrellis",
    ):
        planted.parent.mkdir(parents=True)
        planted.write_text("#!/bin/sh\necho PLANTED\nexit 0\n", encoding="utf-8")
        planted.chmod(0o755)
    run_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **odd}
    if "HOME" not in odd and "XDG_DATA_HOME" in odd:
        run_env["HOME"] = str(tmp_path / "collaborator")
    bash, _ = commands(loc)[0]
    proc = subprocess.run(
        ["bash", "-c", bash], env=run_env, cwd=repo, capture_output=True, text=True
    )
    assert proc.returncode == 0 and "PLANTED" not in proc.stdout
    assert (
        "GuardTrellis blocked this prompt" in json.loads(proc.stdout)["modifiedTransformedPrompt"]
    )


def test_the_portable_powershell_command_refuses_without_an_absolute_localappdata(loc, state):
    put(loc, state, portable=True)
    _, powershell = commands(loc)[0]
    guard = "if ($env:LOCALAPPDATA -notmatch '^([A-Za-z]:\\\\|\\\\\\\\[^\\\\])') { g }; "
    assert _guard.unguarded(powershell).startswith(guard)
    # The pattern PowerShell applies: a drive root or a UNC share, nothing relative.
    import re

    pattern = re.compile(r"^([A-Za-z]:\\|\\\\[^\\])", re.IGNORECASE)
    for good in ("C:\\Users\\u\\AppData\\Local", "\\\\server\\share\\u"):
        assert pattern.match(good)
    for bad in ("", "Local", "\\Programs", "C:Local", "\\\\\\x"):
        assert not pattern.match(bad)


@pytest.mark.parametrize("xdg", ["rel", "./rel"])
def test_doctor_says_portable_hooks_refuse_with_a_relative_xdg_data_home(
    loc, state, monkeypatch, xdg
):
    put(loc, state, portable=True)
    monkeypatch.setenv("XDG_DATA_HOME", xdg)
    check = _checks(loc, state)["copilot binary"]
    assert not check.ok and "XDG_DATA_HOME" in check.message
    assert str(loc.project) not in check.message


def test_upgrade_keeps_a_portable_file_portable(loc, state):
    put(loc, state, portable=True)
    before = hooks_file(loc).read_bytes()
    ins.upgrade(["copilot"], loc=loc, state=state, binary=["/opt/new/guardtrellis"], out=print)
    assert hooks_file(loc).read_bytes() == before


def test_uninstall_removes_the_portable_file(loc, state):
    put(loc, state, portable=True)
    ins.uninstall("copilot", "project", loc=loc, state=state, out=lambda _: None)
    assert not hooks_file(loc).exists()


def _checks(loc: Locations, state: Path) -> dict[str, doctor.Check]:
    found = doctor._host_checks("copilot", loc, True, lambda _argv: None, state)
    return {check.name: check for check in found}


def test_doctor_accepts_portable_entries_and_checks_this_users_stable_path(loc, state):
    # The stable path of this machine's shell: on Windows the PowerShell command's, under
    # LOCALAPPDATA (a Windows XDG_DATA_HOME is no absolute path for the bash command).
    loc = dataclasses.replace(loc, platform=sys.platform)
    put(loc, state, portable=True)
    found = _checks(loc, state)
    assert "copilot entries" not in found, "portable entries are not 'edited'"
    assert "copilot binary path" not in found, "portable entries do not 'call another binary'"
    stable = hc.portable_binary(os.environ, loc.home, loc.platform)
    assert not found["copilot binary"].ok and str(stable) in found["copilot binary"].message
    stable.parent.mkdir(parents=True)
    stable.write_bytes(b"fictional")
    stable.chmod(0o755)
    assert "copilot binary" not in _checks(loc, state)


def test_doctor_still_flags_an_edited_portable_entry(loc, state):
    put(loc, state, portable=True)
    data = json.loads(hooks_file(loc).read_text(encoding="utf-8"))
    data["hooks"]["preToolUse"][0]["bash"] += " --policy audit"
    hooks_file(loc).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    assert not _checks(loc, state)["copilot entries"].ok


def test_the_command_line_takes_portable_for_install_only(loc, state, monkeypatch, capsys):
    monkeypatch.chdir(loc.project)
    assert ins.main("install", ["copilot", "--scope", "project", "--portable", "--dry-run"]) == 0
    shown = capsys.readouterr().out
    assert hc.PORTABLE_BASH_BINARY in shown
    assert not hooks_file(loc).exists()
    assert ins.main("uninstall", ["copilot", "--scope", "project", "--portable"]) == 2
    assert ins.main("install", ["copilot", "--portable"]) == 1


def test_a_portable_install_records_its_policy_and_upgrade_keeps_both(loc, state):
    put(loc, state, portable=True, policy="secrets")
    before = hooks_file(loc).read_bytes()
    assert all("--policy secrets" in bash for bash, _ in commands(loc))
    receipt = ins.read_receipt(state, hc.targets("copilot", "project", loc)[0])
    assert receipt is not None and receipt["policy"] == "secrets" and receipt["portable"] is True
    ins.upgrade(["copilot"], loc=loc, state=state, binary=["/opt/new/guardtrellis"], out=print)
    assert hooks_file(loc).read_bytes() == before
    assert "copilot entries" not in _checks(loc, state)


def test_doctor_fix_for_an_edited_portable_file_says_portable(loc, state):
    put(loc, state, portable=True, policy="secrets")
    data = json.loads(hooks_file(loc).read_text(encoding="utf-8"))
    data["hooks"]["preToolUse"][0]["timeoutSec"] = 5
    hooks_file(loc).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    check = _checks(loc, state)["copilot entries"]
    assert not check.ok
    assert "guardtrellis install copilot --scope project --portable --policy secrets" in check.fix
