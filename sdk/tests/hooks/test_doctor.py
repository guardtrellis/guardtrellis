"""doctor: read-only, one line per check with its fix, exit 1 on any warning. Host versions
come from a mocked runner."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest
from hookutil import host_free_path
from hypothesis import given
from hypothesis import strategies as st
from pluginutil import claude_plugin, cursor_plugin, settings, stable_binary

from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import doctor
from guardtrellis.cli import install as ins
from guardtrellis.cli._hostconfig import Locations

CURRENT = hc.binary_argv()


@pytest.fixture
def loc(tmp_path: Path, isolate: dict[str, str]) -> Locations:
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    return Locations(Path(isolate["HOME"]), project, "linux", tmp_path / "root")


def versions(**found: str) -> doctor.Runner:
    def runner(argv: Sequence[str]) -> str | None:
        return found.get(argv[0])

    return runner


def put(
    loc: Locations, host: str, scope: str, binary: list[str] = CURRENT, policy: str | None = None
) -> None:
    ins.install(
        host,
        scope,
        loc=loc,
        state=ins.state_dir(),  # where doctor looks (XDG_STATE_HOME is isolated)
        binary=binary,
        out=lambda _: None,
        check_other_routes=False,
        policy=policy,
    )


def checks(loc: Locations, hosts: Sequence[str], **kw: object) -> dict[str, doctor.Check]:
    found, _ = doctor.run(hosts, loc=loc, runner=kw.pop("runner", versions()), **kw)  # type: ignore[arg-type]
    return {check.name: check for check in found}


def test_nothing_installed_is_information_not_a_warning(loc):
    found = checks(loc, hc.HOSTS)
    assert all(check.ok or check.info for check in found.values())
    assert found["claude-code hooks"].info and found["claude-code hooks"].message == "not installed"


def test_asking_about_one_host_that_is_not_installed_warns_with_the_fix(loc):
    found = checks(loc, ["cursor"], explicit=True)
    assert (
        not found["cursor hooks"].ok and found["cursor hooks"].fix == "guardtrellis install cursor"
    )


@pytest.mark.parametrize(
    "output,ok",
    [("2.1.334 (Claude Code)", True), ("2.1.294 (Claude Code)", False), ("1.0.0", False)],
)
def test_claude_code_needs_2_1_295_for_on_failure(loc, output, ok):
    check = checks(loc, ["claude-code"], runner=versions(claude=output))["claude-code version"]
    assert check.ok is ok
    if not ok:
        assert "2.1.295" in check.fix


@pytest.mark.parametrize(
    "output,ok",
    [("codex-cli 0.173.0", True), ("codex-cli 0.180.2", True), ("codex-cli 0.172.9", False)],
)
def test_codex_needs_0_173_for_on_failure(loc, output, ok):
    """Codex applies `onFailure: "block"` from 0.173 (WS2 review 1, B1); older Codex lets
    the action through when the hook fails, so doctor warns."""
    check = checks(loc, ["codex"], runner=versions(codex=output))["codex version"]
    assert check.ok is ok
    if not ok:
        assert check.fix is not None and "0.173.0" in check.fix


@pytest.mark.parametrize(
    "output,ok",
    [
        ("GitHub Copilot CLI 1.0.115.", True),
        ("GitHub Copilot CLI 1.0.129.", True),
        ("GitHub Copilot CLI 1.0.114.", False),
    ],
)
def test_copilot_needs_1_0_115_to_check_every_prompt(loc, output, ok):
    """Before 1.0.115 a message sent while the agent works skips the prompt hook."""
    check = checks(loc, ["copilot"], runner=versions(copilot=output))["copilot version"]
    assert check.ok is ok
    if not ok:
        assert "prompts sent while the agent works are not checked" in check.message
        assert check.fix is not None and "1.0.115" in check.fix


@pytest.mark.parametrize("host,variable", [("codex", "CODEX_HOME"), ("copilot", "COPILOT_HOME")])
def test_a_relocated_host_home_warns_when_the_user_scope_is_installed(
    loc, monkeypatch, tmp_path, host, variable
):
    """Review 1, N9: with CODEX_HOME or COPILOT_HOME set elsewhere, the host reads user hooks
    from there, not from the ~/.codex or ~/.copilot install wrote: they do not run."""
    put(loc, host, "user")
    monkeypatch.setenv(variable, str(tmp_path / "elsewhere"))
    check = checks(loc, [host])[f"{host} home"]
    assert not check.ok and variable in check.message and "do not run" in check.message
    assert check.fix is not None and "--scope project" in check.fix
    default = loc.home / (".codex" if host == "codex" else ".copilot")
    monkeypatch.setenv(variable, str(default))
    assert f"{host} home" not in checks(loc, [host])


def test_a_relocated_host_home_is_fine_for_a_project_install(loc, monkeypatch, tmp_path):
    put(loc, "codex", "project")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "elsewhere"))
    assert "codex home" not in checks(loc, ["codex"])


def test_a_clean_install_passes(loc):
    for host in hc.HOSTS:
        put(loc, host, "project")
    found = checks(loc, hc.HOSTS, runner=versions(claude="2.1.300", codex="codex-cli 0.173.1"))
    failing = [c for c in found.values() if not (c.ok or c.info)]
    assert not failing, failing
    assert found["codex version"].message == "0.173.1"
    assert found["codex trust"].info


def test_duplicates_edits_moved_and_missing_binaries_warn(loc):
    put(loc, "claude-code", "user")
    put(loc, "claude-code", "project")
    found = checks(loc, ["claude-code"])
    assert (
        not found["claude-code hooks"].ok and "more than once" in found["claude-code hooks"].message
    )

    path = loc.project / ".claude" / "settings.json"
    data = json.loads(path.read_text())
    del data["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"]
    path.write_text(json.dumps(data))
    found = checks(loc, ["claude-code"])
    assert not found["claude-code entries"].ok and str(path) in found["claude-code entries"].message

    put(loc, "codex", "user", binary=["/nowhere/guardtrellis"])
    found = checks(loc, ["codex"])
    assert not found["codex binary path"].ok and "trust" in found["codex binary path"].fix
    assert not found["codex binary"].ok and "/nowhere/guardtrellis" in found["codex binary"].message


def test_entries_of_an_older_form_warn_even_at_the_same_binary_path(loc):
    """Review 2, N2: Codex entries an earlier GuardTrellis wrote (no onFailure), matching
    their receipt and calling the same binary, are not this release's form: doctor says so
    and names upgrade, which rewrites them."""
    put(loc, "codex", "user")
    [target] = hc.targets("codex", "user", loc)
    data = json.loads(target.path.read_text())
    for groups in data["hooks"].values():
        for group in groups:
            for handler in group["hooks"]:
                del handler["onFailure"]
    text = json.dumps(data, indent=2) + "\n"
    target.path.write_text(text)
    receipt = ins.read_receipt(ins.state_dir(), target)
    assert receipt is not None
    receipt["entries_sha256"] = ins.entries_digest(text, "codex")  # as that release recorded
    ins._save_receipt(ins.state_dir(), target, receipt)
    found = checks(loc, ["codex"])
    entries = found["codex entries"]
    assert not entries.ok and "older form" in entries.message
    assert str(target.path) in entries.message
    assert entries.fix is not None and entries.fix.startswith("guardtrellis upgrade codex")
    assert "edited" not in entries.message
    ins.upgrade(["codex"], loc=loc, state=ins.state_dir(), binary=CURRENT, out=lambda _: None)
    found = checks(loc, ["codex"])
    assert "codex entries" not in found
    assert all(c.ok or c.info for c in found.values() if c.name != "codex version")


@pytest.mark.parametrize("host", ["claude-code", "cursor"])
def test_a_plugin_and_installed_hooks_are_two_routes_and_warn(loc, isolate, host):
    """One install route per host (WS2): hooks installed with `guardtrellis install` and
    GuardTrellis's working plugin for the same host both run, so doctor warns and names
    both."""
    put(loc, host, "user")
    stable_binary(isolate)
    where = str(claude_plugin(loc.home) if host == "claude-code" else cursor_plugin(loc.home))
    check = checks(loc, [host])[f"{host} hooks"]
    assert not check.ok and not check.info
    assert "plugin" in check.message and where in check.message
    assert str(loc.home) in check.message  # the installed scope's file is named too
    assert check.fix is not None and f"guardtrellis uninstall {host} --scope user" in check.fix
    assert "plugin" in check.fix


def test_a_plugin_alone_is_the_route_not_a_missing_install(loc, isolate):
    """With the working plugin and no installed hooks, the hooks come from the plugin:
    doctor says so instead of `not installed`, even when asked about the host."""
    stable_binary(isolate)
    where = str(claude_plugin(loc.home))
    check = checks(loc, ["claude-code"], explicit=True)["claude-code hooks"]
    assert check.ok and not check.info
    assert "plugin" in check.message and where in check.message


def test_a_disabled_plugin_is_not_a_route_and_warns(loc, isolate):
    """`claude plugin disable` writes enabledPlugins false: the plugin is no route, doctor
    fails, and installed hooks are the only route (review 1, S2)."""
    put(loc, "claude-code", "user")
    stable_binary(isolate)
    claude_plugin(loc.home)
    settings(
        loc.home / ".claude" / "settings.json", enabledPlugins={"guardtrellis@guardtrellis": False}
    )
    found = checks(loc, ["claude-code"])
    assert found["claude-code hooks"].ok and found["claude-code hooks"].message.startswith(
        "installed: user ("
    )
    assert not found["claude-code plugin"].ok and "disabled" in found["claude-code plugin"].message


def test_claude_code_settings_that_switch_hooks_off_warn(loc):
    put(loc, "claude-code", "user")
    local = loc.project / ".claude" / "settings.local.json"
    local.parent.mkdir(parents=True)
    local.write_text('{"disableAllHooks": true}')
    found, _ = doctor.run(["claude-code"], loc=loc, runner=versions())
    assert any("disableAllHooks" in c.message and not c.ok for c in found)


def test_cursor_project_install_without_its_ignore_block_warns(loc):
    put(loc, "cursor", "project")
    (loc.project / ".cursorignore").unlink()
    found = checks(loc, ["cursor"])
    assert not found["cursor .cursorignore"].ok


def _tree(root: Path) -> dict[str, tuple[int, int]]:
    out = {}
    for directory, dirs, files in os.walk(root):
        for name in [*dirs, *files]:
            info = os.lstat(Path(directory) / name)
            out[os.path.join(directory, name)] = (info.st_size, info.st_mtime_ns)
    return out


def test_doctor_is_read_only_and_exits_1_on_a_warning(env, tmp_path):
    project = tmp_path / "proj"
    (project / ".git").mkdir(parents=True)

    def gt(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "guardtrellis", *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=project,
            timeout=60,
        )

    assert gt("install", "codex", "--scope", "project").returncode == 0
    before = _tree(tmp_path)
    proc = gt("doctor")
    assert _tree(tmp_path) == before
    assert proc.returncode == 0, proc.stdout
    lines = proc.stdout.splitlines()
    assert all(line.split()[0] in ("ok", "warn", "info") for line in lines)
    assert any(line.startswith("ok    codex hooks: installed: project") for line in lines)
    hooks = project / ".codex" / "hooks.json"
    data = json.loads(hooks.read_text())
    data["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 1
    hooks.write_text(json.dumps(data))
    proc = gt("doctor", "--host", "codex", "--json")
    assert proc.returncode == 1
    body = json.loads(proc.stdout)
    assert body["ok"] is False
    # WS1.5's delivery module reports the running binary; nothing was attested here.
    binary = body["binary"]
    assert binary["version"] and binary["frozen"] is False
    assert binary["attestation"]["state"] != "verified"
    warned = [c for c in body["checks"] if not c["ok"] and not c["info"]]
    assert warned and all(c["fix"] for c in warned)
    assert gt("doctor", "--host", "notepad").returncode == 2


def test_a_real_host_cli_on_the_machines_path_never_runs_from_a_test(tmp_path):
    """A host CLI installed on the machine (here a planted Copilot that writes its start-up
    state into HOME, as the real one does) is shadowed by the fixtures' stand-ins: doctor
    reports it not found and nothing is written."""
    machine = tmp_path / "machine-bin"
    machine.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    planted = machine / ("copilot.cmd" if sys.platform == "win32" else "copilot")
    if sys.platform == "win32":
        planted.write_text(
            '@mkdir "%HOME%\\.cache\\copilot"\r\n@echo 1.0.119\r\n', encoding="utf-8"
        )
    else:
        planted.write_text(
            '#!/bin/sh\nmkdir -p "$HOME/.cache/copilot"\necho 1.0.119\n', encoding="utf-8"
        )
        planted.chmod(0o755)
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    env["PATH"] = host_free_path(
        tmp_path / "stubs", os.pathsep.join([str(machine), os.environ.get("PATH", "")])
    )
    code = (
        "from guardtrellis.cli import doctor; import sys; "
        "sys.stdout.write(str(doctor.run_version(['copilot', '--version'])))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=60
    )
    assert out.stdout == "None", out.stderr
    assert not (home / ".cache").exists()
    # Without the stand-ins, the planted CLI would have run (the guard has teeth).
    env["PATH"] = os.pathsep.join([str(machine), os.environ.get("PATH", "")])
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=60
    )
    assert out.stdout == "1.0.119" and (home / ".cache" / "copilot").is_dir()


def test_doctor_accepts_the_policy_install_was_given_and_no_other(loc):
    put(loc, "codex", "user", policy="privacy")
    found = checks(loc, ["codex"])
    assert "codex entries" not in found or found["codex entries"].ok
    path = loc.home / ".codex" / "hooks.json"
    # Every entry changed alike is still an edit: install was given privacy.
    path.write_text(path.read_text().replace("--policy privacy", "--policy audit"))
    assert not checks(loc, ["codex"])["codex entries"].ok
    put(loc, "codex", "user")  # reinstall without --policy: the default entries
    assert "--policy" not in path.read_text()
    found = checks(loc, ["codex"])
    assert "codex entries" not in found or found["codex entries"].ok


# --- Host CLIs are found on a cleaned PATH, never in the current directory (int-fix 1) ---


def _fake_cli(directory: Path, name: str, marker: Path, version: str = "9.9.9") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / name
    # Shell builtins only: the PATH under test may hold no directory with touch in it.
    script.write_text(f"#!/bin/sh\n: > '{marker}'\necho '{version}'\n")
    script.chmod(0o755)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell scripts as fake CLIs")
@pytest.mark.parametrize("entry", ["", ".", "repo", "CWD"], ids=["empty", "dot", "relative", "cwd"])
def test_doctor_never_runs_a_host_cli_planted_in_the_repository(tmp_path, monkeypatch, entry):
    repo = tmp_path / "repo"
    marker = tmp_path / "PLANTED_RAN"
    _fake_cli(repo, "claude", marker)
    monkeypatch.chdir(tmp_path if entry == "repo" else repo)
    path_entry = str(repo) if entry == "CWD" else entry
    monkeypatch.setenv("PATH", os.pathsep.join([path_entry, "/nonexistent-gt-bin"]))
    assert doctor.run_version(["claude", "--version"]) is None
    assert not marker.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell scripts as fake CLIs")
def test_doctor_runs_a_host_cli_from_an_absolute_path_entry(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    marker = tmp_path / "RAN"
    _fake_cli(bin_dir, "codex", marker, "codex-cli 0.98.0")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(bin_dir)]))
    assert doctor.run_version(["codex", "--version"]) == "codex-cli 0.98.0"
    assert marker.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell scripts as fake CLIs")
def test_a_host_cli_version_is_read_as_utf8_whatever_the_locale(tmp_path):
    """Read in the locale's encoding (cp1252 on Windows, ASCII under LC_ALL=C here), a
    byte the encoding does not define raised UnicodeDecodeError out of doctor."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    claude = bin_dir / "claude"
    claude.write_bytes(b"#!/bin/sh\nprintf '2.1.300 (Claude Code) \\342\\234\\223\\n'\n")
    claude.chmod(0o755)
    code = (
        "import json; from guardtrellis.cli import doctor; "
        "print(json.dumps(doctor.run_version(['claude', '--version'])))"
    )
    env = {**os.environ, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    env["PATH"] = os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"])
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, env=env, cwd=tmp_path, timeout=60
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    assert json.loads(proc.stdout) == "2.1.300 (Claude Code) \u2713"


def test_on_windows_only_exe_and_cmd_in_absolute_entries_count(tmp_path, monkeypatch):
    seen: list[str] = []
    monkeypatch.setattr(doctor.sys, "platform", "win32")
    monkeypatch.setattr(doctor.os.path, "isfile", lambda path: seen.append(path) or False)
    # Joined as Windows joins PATH (review N7, M11): with ":" the patched win32 saw a single
    # entry, and a doctor that counted every entry as absolute still passed.
    monkeypatch.setenv("PATH", ";".join(["C:\\\\Tools", "relative", ".", "", "D:y"]))
    assert doctor.find_executable("claude") is None
    assert [os.path.basename(p.replace("\\\\", "/")) for p in seen] == ["claude.exe", "claude.cmd"]


# --- Windows commands are read as Windows writes them ---------------------------------------

# Characters list2cmdline treats specially, and some that it does not.
_ARG = st.text(alphabet=st.sampled_from(" \t\\\"ab:/'C."), max_size=8) | st.text(max_size=8)


@given(st.lists(_ARG, max_size=6))
def test_windows_commands_split_back_into_the_argv_they_were_written_from(argv):
    command = subprocess.list2cmdline(argv)
    assert hc.split_command(command, windows=True) == argv


def test_windows_commands_split_as_the_c_runtime_reads_them():
    split = hc.split_command
    assert split(r"C:\gt\guardtrellis.exe hook codex", True) == [
        r"C:\gt\guardtrellis.exe",
        "hook",
        "codex",
    ]
    assert split(r'"C:\Program Files\GT\gt.exe" a\\"b c" "d\\" \\\"e', True) == [
        r"C:\Program Files\GT\gt.exe",
        "a\\b c",
        "d\\",
        '\\"e',
    ]
    assert split('  a\t "" b  ', True) == ["a", "", "b"]
    assert split(r"C:\gt\guardtrellis.exe hook", False) == ["C:gtguardtrellis.exe", "hook"]


def test_doctor_reads_the_binary_of_windows_entries_with_its_backslashes(
    tmp_path, isolate, monkeypatch
):
    """Entries written for Windows quote for its C runtime (list2cmdline), where a backslash
    is literal. Read as shell words, the binary's path lost its backslashes, and doctor
    warned of a missing binary, another binary and entries of an older form (CI, Windows)."""
    binary = tmp_path / "gt\\bin" / "guardtrellis.exe"  # a backslash, as a Windows path has
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"fictional")
    binary.chmod(0o755)
    monkeypatch.setattr(hc, "binary_argv", lambda: [str(binary)])
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    windows = Locations(Path(isolate["HOME"]), project, "win32", tmp_path / "root")
    put(windows, "codex", "project", binary=[str(binary)])
    [target] = hc.targets("codex", "project", windows)
    entry = json.loads(target.path.read_text())["hooks"]["PreToolUse"][0]
    assert doctor._binary_of(entry, windows=True) == [str(binary)]
    found = checks(windows, ["codex"])
    assert found["codex hooks"].ok
    for name in ("codex binary", "codex binary path", "codex entries"):
        assert name not in found, found[name]
