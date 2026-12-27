"""install, uninstall and upgrade: host config is byte-identical after install then
uninstall, upgrade changes only GuardTrellis's entries, other entries are never touched,
and nothing is written through a link or outside the host's config location.

Every test writes under tmp_path only (HOME, XDG_*, APPDATA and the project all point
there); the session guard in conftest.py fails the run if anything else changed.
"""

from __future__ import annotations

import functools
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import _snapshot
from pluginutil import claude_plugin, cursor_plugin

from guardtrellis.cli import _guard, doctor
from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import install as ins
from guardtrellis.cli._hostconfig import Locations, Refused

BINARY = ["/opt/gt/bin/guardtrellis"]
MOVED = ["/opt/gt-new/bin/guardtrellis"]


@pytest.fixture
def loc(tmp_path: Path, isolate: dict[str, str]) -> Locations:
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    return Locations(
        home=Path(isolate["HOME"]),
        project=project,
        platform="linux",
        managed_root=tmp_path / "root",
        admin_uid=getattr(os, "getuid", lambda: 0)(),
    )


@pytest.fixture
def state(tmp_path: Path) -> Path:
    return tmp_path / "state"


def run(cmd: str, host: str, scope: str, loc: Locations, state: Path, **kw: Any) -> list[Any]:
    messages: list[str] = []
    if cmd == "install":
        return ins.install(
            host,
            scope,
            loc=loc,
            state=state,
            binary=kw.pop("binary", BINARY),
            out=messages.append,
            **kw,
        )
    return ins.uninstall(host, scope, loc=loc, state=state, out=messages.append, **kw)


def files(host: str, scope: str, loc: Locations) -> list[Path]:
    return [target.path for target in hc.targets(host, scope, loc)]


def tree(root: Path) -> dict[str, bytes | None]:
    """Every file and directory under ``root`` with its bytes."""
    found: dict[str, bytes | None] = {}
    for directory, dirs, names in os.walk(root):
        for name in dirs:
            found[os.path.relpath(Path(directory) / name, root)] = None
        for name in names:
            path = Path(directory) / name
            found[os.path.relpath(path, root)] = path.read_bytes()
    return found


OTHER_HOOKS = {
    "claude-code": {
        "model": "opus",
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "lint.sh"}]}
            ]
        },
        "env": {"API_TOKEN": "not-a-real-value"},
    },
    "codex": {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "notify"}]}]}},
    "cursor": {"version": 1, "hooks": {"afterFileEdit": [{"command": "./format.sh"}]}},
}
STYLES = {
    "indent2": lambda value, event: json.dumps(value, indent=2) + "\n",
    "indent4": lambda value, event: json.dumps(value, indent=4),
    "tabs": lambda value, event: json.dumps(value, indent="\t") + "\n",
    "minified": lambda value, event: json.dumps(value, separators=(",", ":")),
    "crlf": lambda value, event: json.dumps(value, indent=2).replace("\n", "\r\n") + "\r\n",
    "empty-object": lambda value, event: "{}\n",
    "empty-hooks": lambda value, event: '{\n  "hooks": {}\n}\n',
    # Review 1 (S5): empty containers that hold whitespace.
    "newline-object": lambda value, event: "{\n}\n",
    "space-object": lambda value, event: "{ }",
    "whitespace-hooks": lambda value, event: '{"hooks": {\n  }}',
    "whitespace-event": lambda value, event: (
        '{\n  "hooks": {\n    "' + event + '": [\n    ]\n  }\n}\n'
    ),
    "space-event": lambda value, event: '{"hooks": {"' + event + '": [ ]}}',
}
CASES = [
    (host, scope)
    for host in hc.HOSTS
    for scope in hc.SCOPES
    if not (host == "copilot" and scope == "managed")
]


def _seed(host: str, scope: str, loc: Locations, style: str | None) -> None:
    if style is None or host == "copilot":
        return
    target = hc.targets(host, scope, loc)[0].path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(STYLES[style](OTHER_HOOKS[host], hc.EVENTS[host][1]).encode())
    if host == "cursor" and scope == "project":
        (loc.project / ".cursorignore").write_text("node_modules/\ndist")


@pytest.mark.parametrize("style", [None, *STYLES])
@pytest.mark.parametrize("host,scope", CASES)
def test_install_upgrade_uninstall_leave_config_byte_identical(loc, state, host, scope, style):
    _seed(host, scope, loc, style)
    root = (
        loc.managed_root if scope == "managed" else (loc.home if scope == "user" else loc.project)
    )
    assert root is not None
    root.mkdir(parents=True, exist_ok=True)
    for target in hc.targets(host, scope, loc):
        # /etc, /Library/Application Support... exist on a real system.
        target.root.parent.mkdir(parents=True, exist_ok=True)
    before = tree(root)
    run("install", host, scope, loc, state)
    installed = tree(root)
    assert installed != before
    for path in files(host, scope, loc):
        if path.suffix == ".json":
            data = json.loads(path.read_text())
            assert ins.ours_in(path.read_text(), host) == len(hc.EVENTS[host])
            if style is not None and host != "copilot":
                # Everything that was there is still there.
                for key, value in OTHER_HOOKS[host].items():
                    if key != "hooks" and style in (
                        "indent2",
                        "indent4",
                        "tabs",
                        "minified",
                        "crlf",
                    ):
                        assert data[key] == value
    run("install", host, scope, loc, state)  # upgrade, same binary
    assert tree(root) == installed
    run("install", host, scope, loc, state, binary=MOVED)  # upgrade, moved binary
    moved = tree(root)
    assert moved != installed
    run("install", host, scope, loc, state)
    assert tree(root) == installed
    run("uninstall", host, scope, loc, state)
    assert tree(root) == before
    assert not list(state.glob("*.json"))


def test_entries_call_the_binary_by_absolute_path_with_the_hosts_fail_closed_settings(loc, state):
    for host in hc.HOSTS:
        run("install", host, "project", loc, state, check_other_routes=False)
    claude = json.loads((loc.project / ".claude" / "settings.json").read_text())["hooks"]
    handler = claude["PreToolUse"][0]["hooks"][0]
    assert shlex.split(handler["command"]) == [
        *BINARY,
        "hook",
        "claude-code",
        "--protocol",
        "1",
        "--event",
        "PreToolUse",
    ]
    assert handler["onFailure"] == "block" and handler["timeout"] == 30
    assert "matcher" not in claude["UserPromptSubmit"][0]
    assert claude["PostToolUseFailure"][0]["hooks"][0]["onFailure"] == "continue"
    codex = json.loads((loc.project / ".codex" / "hooks.json").read_text())["hooks"]
    assert set(codex) == {"UserPromptSubmit", "PreToolUse", "PostToolUse"}
    # Codex 0.173+ applies the event's blocking behaviour when a hook fails (WS2 review 1, B1).
    for event, groups in codex.items():
        assert groups[0]["hooks"][0]["onFailure"] == "block", event
    copilot = json.loads((loc.project / ".github" / "hooks" / "guardtrellis.json").read_text())
    entry = copilot["hooks"]["preToolUse"][0]
    assert copilot["version"] == 1 and entry["timeoutSec"] == 30
    assert shlex.split(entry["bash"])[-2:] == ["--event", "preToolUse"]
    # Copilot has no fail-closed setting, so its commands carry a guard (test_copilot_guard.py).
    powershell = _guard.powershell("preToolUse") + "g '/opt/gt/bin/guardtrellis' 'hook' 'copilot'"
    assert entry["powershell"].startswith(powershell)
    assert entry["bash"].startswith(_guard.sh("preToolUse") + "g /opt/gt/bin/guardtrellis hook")
    cursor = json.loads((loc.project / ".cursor" / "hooks.json").read_text())
    assert cursor["version"] == 1
    assert all(item[0]["failClosed"] is True for item in cursor["hooks"].values())
    ignore = (loc.project / ".cursorignore").read_text()
    assert ".env" in ignore.splitlines() and "!.env.example" in ignore.splitlines()


def test_codex_hook_command_is_byte_stable_across_upgrades(loc, state):
    run("install", "codex", "user", loc, state)
    path = loc.home / ".codex" / "hooks.json"
    first = path.read_bytes()
    commands = {
        h["command"]
        for groups in json.loads(first)["hooks"].values()
        for g in groups
        for h in g["hooks"]
    }
    assert commands == {
        f"/opt/gt/bin/guardtrellis hook codex --protocol 1 --event {event}"
        for event in hc.EVENTS["codex"]
    }
    run("install", "codex", "user", loc, state)
    assert path.read_bytes() == first


def test_windows_commands_are_quoted_for_cmd_and_powershell(loc):
    entries = hc.entries("copilot", ["C:\\Program Files\\GT\\guardtrellis.exe"], "win32")
    command = entries["preToolUse"]["powershell"]
    guard = _guard.powershell("preToolUse")
    assert command.startswith(guard + "g 'C:\\Program Files\\GT\\guardtrellis.exe' 'hook'")
    assert hc.runs_guardtrellis(command, "copilot")
    claude = hc.entries("claude-code", ["C:\\Program Files\\GT\\guardtrellis.exe"], "win32")
    command = claude["PreToolUse"]["hooks"][0]["command"]
    assert command.startswith('"C:\\Program Files\\GT\\guardtrellis.exe" hook claude-code')
    assert hc.runs_guardtrellis(command, "claude-code")


def test_install_never_touches_other_hooks_in_a_shared_group(loc, state):
    path = loc.home / ".claude" / "settings.json"
    run("install", "claude-code", "user", loc, state)
    data = json.loads(path.read_text())
    data["hooks"]["PreToolUse"][0]["hooks"].append({"type": "command", "command": "mine.sh"})
    path.write_text(json.dumps(data, indent=2) + "\n")
    run("uninstall", "claude-code", "user", loc, state)
    left = json.loads(path.read_text())
    assert left["hooks"]["PreToolUse"] == [
        {"matcher": "*", "hooks": [{"type": "command", "command": "mine.sh"}]}
    ]


@pytest.mark.parametrize(
    "content,problem",
    [
        ("{not json", "not valid JSON"),
        ("[]", "does not hold a JSON object"),
        ('{"hooks": []}', "hooks is not an object"),
        ('{"hooks": {"PreToolUse": {}}}', "hooks.PreToolUse is not an array"),
        (b"\xff\xfe", "not UTF-8"),
    ],
)
def test_install_refuses_to_overwrite_what_it_cannot_read(loc, state, content, problem):
    path = loc.home / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    original = path.read_bytes()
    with pytest.raises(Refused, match=problem):
        run("install", "claude-code", "user", loc, state)
    assert path.read_bytes() == original


def test_copilot_refuses_a_file_of_the_same_name_it_did_not_write(loc, state):
    path = loc.project / ".github" / "hooks" / "guardtrellis.json"
    path.parent.mkdir(parents=True)
    path.write_text('{"version": 1, "hooks": {"preToolUse": [{"bash": "other"}]}}')
    with pytest.raises(Refused, match="not GuardTrellis's"):
        run("install", "copilot", "project", loc, state)
    with pytest.raises(Refused, match="not GuardTrellis's"):
        run("uninstall", "copilot", "project", loc, state)


def test_managed_copilot_is_refused(loc, state):
    with pytest.raises(Refused, match="no documented managed hook location"):
        run("install", "copilot", "managed", loc, state)


def test_one_route_per_host(loc, state):
    run("install", "claude-code", "user", loc, state)
    with pytest.raises(Refused, match="already installed for claude-code in the user scope"):
        run("install", "claude-code", "project", loc, state)
    # GuardTrellis's plugin, installed as the host installs it, is the other route (WS2;
    # tests/hooks/test_plugin_routes.py has the cases where a plugin is no route).
    claude_plugin(loc.home, scope="project", project=loc.project)
    with pytest.raises(Refused, match="plugin for claude-code is already active"):
        run("install", "claude-code", "user", loc, state)
    cursor_plugin(loc.home)
    with pytest.raises(Refused, match="plugin for cursor"):
        run("install", "cursor", "user", loc, state)
    hooks = loc.home / ".codex" / "hooks.json"
    hooks.parent.mkdir(parents=True)
    hooks.write_text(
        '{"hooks": {"PreToolUse": [{"hooks": [{"command": "~/gt/guardtrellis.sh"}]}]}}'
    )
    with pytest.raises(Refused, match="did not write"):
        run("install", "codex", "user", loc, state)


def test_dry_run_prints_the_change_and_writes_nothing(loc, state, capsys):
    root = loc.home
    before = tree(root)
    messages: list[str] = []
    ins.install(
        "cursor", "user", loc=loc, state=state, binary=BINARY, dry_run=True, out=messages.append
    )
    assert tree(root) == before and not state.exists()
    assert "would become" in messages[0] and "failClosed" in messages[0]


# --- Links and locations -------------------------------------------------------------------


def test_a_config_file_that_is_a_link_is_refused_and_left_alone(loc, state, tmp_path):
    elsewhere = tmp_path / "dotfiles" / "settings.json"
    elsewhere.parent.mkdir()
    elsewhere.write_text("{}\n")
    link = loc.home / ".claude" / "settings.json"
    link.parent.mkdir(parents=True)
    link.symlink_to(elsewhere)
    with pytest.raises(Refused, match="symbolic link"):
        run("install", "claude-code", "user", loc, state)
    with pytest.raises(Refused, match="symbolic link"):
        run("uninstall", "claude-code", "user", loc, state)
    assert elsewhere.read_text() == "{}\n" and os.path.islink(link)


def test_a_config_directory_leading_outside_the_location_is_refused(loc, state, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (loc.home / ".cursor").symlink_to(outside)
    with pytest.raises(Refused, match="resolves outside"):
        run("install", "cursor", "user", loc, state)
    assert list(outside.iterdir()) == []


def test_a_link_inside_the_location_owned_by_the_user_is_followed(loc, state):
    real = loc.home / "dotfiles" / "claude"
    real.mkdir(parents=True)
    (loc.home / ".claude").symlink_to(real)
    run("install", "claude-code", "user", loc, state)
    assert ins.ours_in((real / "settings.json").read_text(), "claude-code") == 4
    run("uninstall", "claude-code", "user", loc, state)
    assert list(real.iterdir()) == []


@pytest.mark.skipif(sys.platform == "win32", reason="link owners are POSIX uids")
def test_a_link_owned_by_another_user_is_refused(loc, state, monkeypatch):
    real = loc.home / "shared"
    real.mkdir()
    (loc.home / ".codex").symlink_to(real)
    true_lstat = os.lstat

    class Foreign:
        def __init__(self, info: os.stat_result):
            self.info = info

        def __getattr__(self, name: str) -> Any:
            return getattr(self.info, name)

        @property
        def st_uid(self) -> int:
            return os.getuid() + 1

    def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        info = true_lstat(path, *args, **kwargs)
        return Foreign(info) if Path(path) == loc.home / ".codex" else info

    monkeypatch.setattr(ins.os, "lstat", lstat)
    with pytest.raises(Refused, match="owned by another user"):
        run("install", "codex", "user", loc, state)


def test_writes_replace_the_file_by_rename_and_keep_its_mode(loc, state):
    path = loc.home / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    path.write_text("{}\n")
    os.chmod(path, 0o600)
    inode = path.stat().st_ino
    run("install", "claude-code", "user", loc, state)
    assert path.stat().st_ino != inode
    if os.name == "posix":  # Windows keeps no permission bits, only a read-only flag
        assert (path.stat().st_mode & 0o777) == 0o600
    assert not [p for p in path.parent.iterdir() if p.name.endswith(".guardtrellis")]


def test_receipts_hold_no_config_content(loc, state):
    path = loc.home / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(OTHER_HOOKS["claude-code"]))
    run("install", "claude-code", "user", loc, state)
    (receipt,) = state.glob("*.json")
    text = receipt.read_text()
    assert "not-a-real-value" not in text and "lint.sh" not in text
    if os.name == "posix":  # Windows keeps no permission bits, only a read-only flag
        assert (receipt.stat().st_mode & 0o777) == 0o600


def test_the_session_guard_notices_a_change(tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "a").write_text("1")
    before = _snapshot([watched])
    (watched / "a").write_text("22")
    assert _snapshot([watched]) != before


# --- The CLI ---------------------------------------------------------------------------------


def test_cli_install_and_uninstall_in_a_child_process(env, tmp_path):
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

    assert gt("install", "cursor", "--scope", "project").returncode == 0
    hooks = json.loads((project / ".cursor" / "hooks.json").read_text())
    command = hooks["hooks"]["beforeSubmitPrompt"][0]["command"]
    argv = hc.split_command(command, windows=sys.platform == "win32")
    # Review 1 (S1): isolated, so user site-packages and PYTHON* variables cannot load code.
    assert argv[0] == os.path.abspath(sys.executable) and argv[1:4] == ["-I", "-m", "guardtrellis"]
    assert gt("install", "claude-code", "--scope", "bogus").returncode == 1
    assert gt("install").returncode == 2
    assert gt("upgrade", "--dry-run").returncode == 0
    assert gt("uninstall", "cursor", "--scope=project").returncode == 0
    assert not (project / ".cursor").exists() and not (project / ".cursorignore").exists()
    state = ins.state_dir(env, Path(env["HOME"]))  # XDG_STATE_HOME, or LOCALAPPDATA on Windows
    assert state.is_dir() and not list(state.glob("*.json"))


def test_a_windows_console_script_is_named_with_its_exe_suffix(tmp_path, monkeypatch):
    """The console-script launcher drops ".exe" from argv[0] (...\\Scripts\\guardtrellis),
    and nothing put it back, so on Windows hooks ran python -I -m guardtrellis instead."""
    launcher = tmp_path / "Scripts" / "guardtrellis.exe"
    launcher.parent.mkdir()
    launcher.write_bytes(b"MZ pretend launcher")
    argv0 = str(launcher.with_suffix(""))
    fake = SimpleNamespace(platform="win32", argv=[argv0], executable=sys.executable)
    monkeypatch.setattr(hc, "sys", fake)
    assert hc.binary_argv() == [str(launcher)]
    fake.argv = [str(tmp_path / "Scripts" / "other")]  # not GuardTrellis's launcher
    assert hc.binary_argv()[1:] == [*hc._isolation(), "-m", "guardtrellis"]


def test_the_installed_command_really_runs_the_hook(env, tmp_path):
    project = tmp_path / "proj"
    (project / ".git").mkdir(parents=True)
    subprocess.run(
        [sys.executable, "-m", "guardtrellis", "install", "claude-code", "--scope", "project"],
        env=env,
        cwd=project,
        check=True,
        capture_output=True,
        timeout=60,
    )
    settings = json.loads((project / ".claude" / "settings.json").read_text())
    command = settings["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
    event = {
        "hook_event_name": "UserPromptSubmit",
        "prompt": "hello",
        "session_id": "s",
        "transcript_path": "t",
        "cwd": str(project),
    }
    proc = subprocess.run(
        command,
        shell=True,
        input=json.dumps(event).encode(),
        capture_output=True,
        env=env,
        cwd=project,
        timeout=60,
    )
    assert proc.returncode == 0 and json.loads(proc.stdout) == {}


# --- Review 1 ------------------------------------------------------------------------------


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review_b1_every_entry_names_its_event(loc, state, host):
    entries = hc.entries(host, BINARY, "linux")
    for event, entry in entries.items():
        handlers = entry["hooks"] if "hooks" in entry else [entry]
        for handler in handlers:
            for key in ("command", "bash"):
                if key in handler:
                    words = shlex.split(handler[key])
                    assert words[-2:] == ["--event", event], (host, event, words)
                    assert hc.runs_guardtrellis(handler[key], host)


def test_review_s6_dry_run_shows_only_guardtrellis_entries(loc, state):
    secret_value = "ghp_" + "Q" * 36
    path = loc.home / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    settings = {
        "env": {"GITHUB_TOKEN": secret_value, "ANTHROPIC_API_KEY": "sk-ant-api03-" + "R" * 40},
        "model": "opus",
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"command": f"x {secret_value}"}]}]},
    }
    path.write_text(json.dumps(settings, indent=2) + "\n")
    for command in ("install", "uninstall"):
        if command == "uninstall":
            run("install", "claude-code", "user", loc, state)
        messages: list[str] = []
        kwargs = {"binary": BINARY} if command == "install" else {}
        getattr(ins, command)(
            "claude-code", "user", loc=loc, state=state, dry_run=True, out=messages.append, **kwargs
        )
        text = "\n".join(messages)
        assert secret_value not in text and "sk-ant-api03" not in text
        assert "/opt/gt/bin/guardtrellis hook claude-code" in text
        assert '"env": "\u2026"' in text or '"env": "…"' in text
        assert '"model": "…"' in text or '"model": "\u2026"' in text


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="managed locations are checked by POSIX owner and mode; install does not check them "
    "on Windows (install.managed_problems)",
)
def test_review_s7_managed_install_needs_admin_owned_unwritable_locations(loc, state, tmp_path):
    target = hc.targets("claude-code", "managed", loc)[0]
    target.root.mkdir(parents=True)
    os.chmod(target.root, 0o777)
    with pytest.raises(Refused, match="writable by others"):
        run("install", "claude-code", "managed", loc, state)
    os.chmod(target.root, 0o755)
    foreign = Locations(loc.home, loc.project, "linux", loc.managed_root, admin_uid=os.getuid() + 1)
    with pytest.raises(Refused, match="not owned by"):
        ins.install("claude-code", "managed", loc=foreign, state=state, binary=BINARY, out=print)
    run("install", "claude-code", "managed", loc, state)
    os.chmod(target.path, 0o666)
    found = {c.name: c for c in doctor.run(["claude-code"], loc=loc, runner=lambda argv: None)[0]}
    assert not found["claude-code managed"].ok
    os.chmod(target.path, 0o644)


# --- Int fix 3 (A): install writes canonical entries; an edited one never spreads ------------

REINSTALL_CASES = [(host, scope) for host in hc.HOSTS for scope in ("user", "project")]


def _config_path(host: str, scope: str, loc: Locations) -> Path:
    return hc.targets(host, scope, loc)[0].path


def _tamper(path: Path, flag: str = "--policy audit") -> None:
    """Edit the first GuardTrellis command only, as an agent or a person would."""
    text = path.read_text()
    assert "--protocol 1" in text
    path.write_text(text.replace("--protocol 1", f"--protocol 1 {flag}", 1))


def _entries_check(host: str, loc: Locations, state: Path) -> doctor.Check | None:
    found = {c.name: c for c in doctor.run([host], loc=loc, state=state, runner=lambda a: None)[0]}
    return found.get(f"{host} entries")


def _canonical(host: str, text: str, policy: str | None = None) -> bool:
    """Whether ``text`` holds exactly GuardTrellis's canonical entries for ``host``."""
    found = ins.our_entries(json.loads(text), host)
    expected = hc.entries(host, BINARY, "linux", policy)
    return found == {event: [entry] for event, entry in expected.items()}


def _seed_user_hook(host: str, scope: str, loc: Locations) -> bytes | None:
    """A hook of the user's own beside GuardTrellis's, whose bytes must survive."""
    if host == "copilot":
        return None
    path = _config_path(host, scope, loc)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = OTHER_HOOKS[host]
    path.write_text(json.dumps(data, indent=2) + "\n")
    first = json.dumps(data["hooks"], indent=2).splitlines()[1]
    return first.encode()


@pytest.mark.parametrize("host,scope", REINSTALL_CASES)
def test_reinstall_writes_canonical_entries_and_an_edited_one_never_spreads(
    loc, state, host, scope
):
    kept = _seed_user_hook(host, scope, loc)
    run("install", host, scope, loc, state)
    path = _config_path(host, scope, loc)
    pristine = path.read_bytes()
    assert _canonical(host, path.read_text())
    check = _entries_check(host, loc, state)
    assert check is None or check.ok

    _tamper(path)
    assert path.read_text().count("--policy audit") == 1
    check = _entries_check(host, loc, state)
    assert check is not None and not check.ok, "doctor missed the edited entry"
    assert check.fix and f"guardtrellis install {host}" in check.fix

    run("install", host, scope, loc, state)
    assert "--policy" not in path.read_text(), "an edited entry's flag spread on reinstall"
    assert path.read_bytes() == pristine and _canonical(host, path.read_text())
    if kept is not None:
        assert kept in path.read_bytes()
    check = _entries_check(host, loc, state)
    assert check is None or check.ok, "doctor's baseline was not restored"

    # Doctor's baseline is the canonical entries, not the edited ones: an edit after the
    # reinstall is reported again.
    _tamper(path)
    check = _entries_check(host, loc, state)
    assert check is not None and not check.ok


@pytest.mark.parametrize("host,scope", REINSTALL_CASES)
@pytest.mark.parametrize("flag", ["failClosed", "timeout", "binary"])
def test_reinstall_restores_any_edit_to_an_entry(loc, state, host, scope, flag):
    run("install", host, scope, loc, state)
    path = _config_path(host, scope, loc)
    pristine = path.read_bytes()
    text = path.read_text()
    if flag == "binary":
        edited = text.replace(BINARY[0], "/opt/elsewhere/guardtrellis", 1)
    elif flag == "failClosed":
        edited = re.sub(r'("failClosed"\s*:\s*)true', r"\1false", text, count=1)
        edited = re.sub(r'("onFailure"\s*:\s*)"block"', r'\1"allow"', edited, count=1)
    else:
        edited = re.sub(r'("timeout(Sec)?"\s*:\s*)30', r"\g<1>1", text, count=1)
    if edited == text:
        # Entries without that setting.
        assert (host, flag) in {
            ("codex", "failClosed"),
            ("copilot", "failClosed"),
            ("cursor", "timeout"),
        }
        return
    # As bytes: Windows text mode would turn the final "\n" into "\r\n", and install keeps a
    # file's own line endings, so the bytes below could never match.
    path.write_bytes(edited.encode())
    assert not _entries_check(host, loc, state).ok
    run("install", host, scope, loc, state)
    assert path.read_bytes() == pristine
    check = _entries_check(host, loc, state)
    assert check is None or check.ok


@pytest.mark.parametrize("host,scope", REINSTALL_CASES)
def test_a_policy_given_to_install_applies_to_every_entry(loc, state, host, scope):
    run("install", host, scope, loc, state, policy="privacy")
    path = _config_path(host, scope, loc)
    assert _canonical(host, path.read_text(), "privacy")
    assert "--policy audit" not in path.read_text()
    check = _entries_check(host, loc, state)
    assert check is None or check.ok
    # An edit to one entry is not inherited: install's own --policy is.
    path.write_text(path.read_text().replace("--policy privacy", "--policy audit", 1))
    assert not _entries_check(host, loc, state).ok
    run("install", host, scope, loc, state, policy="privacy")
    assert _canonical(host, path.read_text(), "privacy")
    # Upgrade never changes the policy: with an entry edited it refuses and says what to run.
    path.write_text(path.read_text().replace("--policy privacy", "--policy audit", 1))
    edited = path.read_bytes()
    with pytest.raises(Refused, match=f"install {host} --scope {scope} --policy NAME"):
        ins.upgrade([host], loc=loc, state=state, binary=MOVED, out=lambda _: None)
    assert path.read_bytes() == edited
    # Once settled, upgrade keeps the policy and says so.
    run("install", host, scope, loc, state, policy="privacy")
    said: list[str] = []
    ins.upgrade([host], loc=loc, state=state, binary=MOVED, out=said.append)
    assert any("keeping privacy" in line for line in said)
    found = ins.our_entries(json.loads(path.read_text()), host)
    assert found == {e: [x] for e, x in hc.entries(host, MOVED, "linux", "privacy").items()}
    # Without --policy, install writes the default entries.
    run("install", host, scope, loc, state)
    assert "--policy" not in path.read_text() and _canonical(host, path.read_text())


def _receipt_file(host: str, scope: str, loc: Locations, state: Path) -> Path:
    return ins._receipt_path(state, hc.targets(host, scope, loc)[0])


def _set_receipt_policy(path: Path, policy: object) -> None:
    receipt = json.loads(path.read_text())
    receipt["policy"] = policy
    path.write_text(json.dumps(receipt))


def _doctor(host: str, loc: Locations, state: Path) -> dict[str, doctor.Check]:
    return {c.name: c for c in doctor.run([host], loc=loc, state=state, runner=lambda a: None)[0]}


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review_s3_an_edited_receipt_is_reported_and_never_applied(loc, state, host):
    """Only the receipt says audit: doctor reports the disagreement, and upgrade refuses
    instead of spreading audit to every entry."""
    run("install", host, "user", loc, state)
    path = _config_path(host, "user", loc)
    before = path.read_bytes()
    _set_receipt_policy(_receipt_file(host, "user", loc, state), "audit")
    receipt = _doctor(host, loc, state)[f"{host} receipt"]
    assert not receipt.ok and "install recorded audit" in receipt.message
    assert "--policy NAME" in (receipt.fix or "")
    with pytest.raises(Refused, match="install recorded audit"):
        ins.upgrade([host], loc=loc, state=state, binary=MOVED, out=lambda _: None)
    assert path.read_bytes() == before and "--policy" not in path.read_text()


def test_upgrade_refuses_a_receipt_policy_it_does_not_know(loc, state):
    run("install", "codex", "user", loc, state, policy="privacy")
    _set_receipt_policy(_receipt_file("codex", "user", loc, state), "lenient --policy audit")
    before = (loc.home / ".codex" / "hooks.json").read_bytes()
    with pytest.raises(Refused, match="does not know"):
        ins.upgrade(["codex"], loc=loc, state=state, binary=MOVED, out=lambda _: None)
    assert (loc.home / ".codex" / "hooks.json").read_bytes() == before
    assert not _doctor("codex", loc, state)["codex receipt"].ok


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review_n4_without_a_receipt_uniform_entries_are_not_trusted(loc, state, host):
    """No receipt and --policy audit on every entry: doctor reports both, and upgrade
    refuses rather than keep or drop the policy."""
    run("install", host, "project", loc, state)
    path = _config_path(host, "project", loc)
    _receipt_file(host, "project", loc, state).unlink()
    text = path.read_text().replace("--protocol 1", "--protocol 1 --policy audit")
    # Copilot's PowerShell commands spell the flags as quoted words.
    path.write_text(text.replace("'--protocol' '1'", "'--protocol' '1' '--policy' 'audit'"))
    edited = path.read_bytes()
    found = _doctor(host, loc, state)
    assert not found[f"{host} receipt"].ok
    assert "no install receipt" in found[f"{host} receipt"].message
    assert not found[f"{host} policy"].ok
    assert "nothing is blocked" in found[f"{host} policy"].message
    with pytest.raises(Refused, match="no install receipt"):
        ins.upgrade([host], loc=loc, state=state, binary=MOVED, out=lambda _: None)
    assert path.read_bytes() == edited


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review_s3_doctor_names_the_policy_and_warns_on_audit(loc, state, host):
    run("install", host, "user", loc, state, policy="privacy")
    found = _doctor(host, loc, state)
    assert "policy: privacy" in found[f"{host} hooks"].message
    assert f"{host} policy" not in found and f"{host} receipt" not in found
    run("install", host, "user", loc, state)
    assert "policy: the default policy" in _doctor(host, loc, state)[f"{host} hooks"].message
    run("install", host, "user", loc, state, policy="audit")
    found = _doctor(host, loc, state)
    assert "policy: audit" in found[f"{host} hooks"].message
    warning = found[f"{host} policy"]
    assert not warning.ok and "nothing is blocked" in warning.message and warning.fix


def _edit_setting(path: Path) -> None:
    """Change one entry without touching its policy: a timeout, or the binary path."""
    text = path.read_text()
    edited = re.sub(r'("timeout(Sec)?"\s*:\s*)30', r"\g<1>1", text, count=1)
    if edited == text:
        edited = text.replace(BINARY[0], "/opt/elsewhere/guardtrellis", 1)
    assert edited != text
    path.write_text(edited)


@pytest.mark.parametrize("host,scope", REINSTALL_CASES)
def test_review_s4_doctors_fix_keeps_the_policy_install_was_given(loc, state, host, scope):
    run("install", host, scope, loc, state, policy="privacy")
    path = _config_path(host, scope, loc)
    _edit_setting(path)
    check = _entries_check(host, loc, state)
    assert check is not None and not check.ok
    assert f"guardtrellis install {host} --scope {scope} --policy privacy" in (check.fix or "")


def _fixes(found: dict[str, doctor.Check]) -> str:
    return " | ".join(check.fix or "" for check in found.values())


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review2_s1_a_receipt_alone_edited_is_never_recommended(loc, state, host):
    """Case 4: only the receipt says audit. Doctor reports the receipt, not an edited hook
    config, and no fix names audit."""
    run("install", host, "user", loc, state)
    _set_receipt_policy(_receipt_file(host, "user", loc, state), "audit")
    found = _doctor(host, loc, state)
    assert not found[f"{host} receipt"].ok
    assert f"{host} entries" not in found, "the hook config was not edited"
    assert "--policy audit" not in _fixes(found)
    assert "--policy NAME" in _fixes(found)


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review2_s1_an_edited_entry_with_an_edited_receipt_names_no_policy(loc, state, host):
    """Case 3: the receipt says audit and one entry was edited too: the entries check's fix
    asks for a policy instead of naming the receipt's."""
    run("install", host, "user", loc, state)
    _set_receipt_policy(_receipt_file(host, "user", loc, state), "audit")
    _edit_setting(_config_path(host, "user", loc))
    found = _doctor(host, loc, state)
    entries = found[f"{host} entries"]
    assert not entries.ok and "--policy NAME" in (entries.fix or "")
    assert "--policy audit" not in _fixes(found)


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review2_n3_policy_given_with_equals_is_read(loc, state, host):
    """--policy=audit on every entry, digest recomputed: doctor still names audit and warns."""
    run("install", host, "user", loc, state)
    path = _config_path(host, "user", loc)
    text = path.read_text().replace("--protocol 1", "--protocol 1 --policy=audit")
    path.write_text(text.replace("'--protocol' '1'", "'--protocol' '1' '--policy=audit'"))
    receipt_path = _receipt_file(host, "user", loc, state)
    receipt = json.loads(receipt_path.read_text())
    receipt["entries_sha256"] = ins.entries_digest(path.read_text(), host)
    receipt_path.write_text(json.dumps(receipt))
    found = _doctor(host, loc, state)
    assert "policy: audit" in found[f"{host} hooks"].message
    assert (
        not found[f"{host} policy"].ok and "nothing is blocked" in found[f"{host} policy"].message
    )


@pytest.mark.parametrize("host", hc.HOSTS)
def test_review2_n4_upgrade_refuses_an_edited_entry_that_still_runs_the_policy(loc, state, host):
    run("install", host, "user", loc, state, policy="privacy")
    path = _config_path(host, "user", loc)
    _edit_setting(path)
    edited = path.read_bytes()
    with pytest.raises(Refused, match="changed since install"):
        ins.upgrade([host], loc=loc, state=state, binary=MOVED, out=lambda _: None)
    assert path.read_bytes() == edited


@pytest.mark.parametrize(
    ("command", "args", "status", "hint"),
    [
        ("install", ["mistyped-value"], 1, "hosts:"),
        ("uninstall", ["mistyped-value"], 1, "hosts:"),
        ("upgrade", ["mistyped-value"], 1, "hosts:"),
        ("install", ["codex", "--scope", "mistyped-value"], 1, "scopes:"),
        ("uninstall", ["codex", "--scope=mistyped-value"], 1, "scopes:"),
        ("install", ["codex", "--policy=mistyped-value"], 2, "policies:"),
    ],
)
def test_installer_diagnostics_list_choices_without_echoing_input(
    command, args, status, hint, env, tmp_path
):
    result = subprocess.run(
        [sys.executable, "-m", "guardtrellis", command, *args],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == status and result.stdout == ""
    assert result.stderr.startswith(f"guardtrellis {command}: ") and hint in result.stderr
    assert "mistyped-value" not in result.stderr


def test_edited_policy_is_not_echoed_by_upgrade_or_doctor(loc, state):
    run("install", "codex", "user", loc, state)
    path = _config_path("codex", "user", loc)
    _tamper(path, "--policy mistyped-value")
    before = path.read_bytes()
    with pytest.raises(Refused, match="unknown policy") as result:
        ins.upgrade(["codex"], loc=loc, state=state, binary=MOVED, out=lambda _: None)
    assert "mistyped-value" not in str(result.value)
    checks = _doctor("codex", loc, state)
    assert not checks["codex receipt"].ok
    assert "mistyped-value" not in repr(checks)
    assert path.read_bytes() == before


def test_cli_install_takes_a_policy_and_refuses_an_unknown_one(env, tmp_path):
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

    assert gt("install", "codex", "--scope", "project", "--policy", "nope").returncode == 2
    assert not (project / ".codex").exists()
    assert gt("install", "codex", "--scope", "project", "--policy=secrets").returncode == 0
    hooks = (project / ".codex" / "hooks.json").read_text()
    assert hooks.count("--policy secrets") == len(hc.EVENTS["codex"])
    assert gt("upgrade", "--policy", "audit").returncode == 2


@pytest.mark.skipif(sys.platform == "win32", reason="a name of bytes that are not UTF-8 is POSIX's")
def test_a_home_whose_name_is_not_utf8_still_has_receipts_and_a_doctor(tmp_path, state, isolate):
    """Receipts are named by a digest of the config's path, encoded as strict UTF-8: a path
    that is not valid UTF-8 raised UnicodeEncodeError out of install and doctor."""
    home = Path(os.fsdecode(os.fsencode(tmp_path) + b"/home-\xff"))
    try:
        home.mkdir()
    except OSError as error:  # APFS takes only UTF-8 names (EILSEQ): no such home there
        pytest.skip(f"this file system refuses a name that is not UTF-8 (errno {error.errno})")
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    odd = Locations(home, project, "linux", tmp_path / "root")
    run("install", "codex", "user", odd, state)
    assert ins.read_receipt(state, hc.targets("codex", "user", odd)[0]) is not None
    found = _doctor("codex", odd, state)
    assert found["codex hooks"].ok
    assert "codex receipt" not in found and "codex entries" not in found
    run("uninstall", "codex", "user", odd, state)
    assert not list(state.glob("*.json"))


def test_review_n4_a_file_changed_during_install_is_not_overwritten(loc, state):
    path = loc.home / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    path.write_text("{}\n")
    (target,) = hc.targets("claude-code", "user", loc)
    change = ins.plan_install(target, BINARY, loc, state)
    path.write_text('{"model": "changed by the host"}\n')
    with pytest.raises(Refused, match="changed"):
        ins.apply(change)
    assert json.loads(path.read_text()) == {"model": "changed by the host"}


def test_review_n5_root_does_not_install_into_another_users_home(loc, state, monkeypatch):
    monkeypatch.setattr(ins, "_euid", lambda: 0)
    monkeypatch.setattr(ins, "_owner", lambda path: 1000)
    with pytest.raises(Refused, match="belongs to another user"):
        run("install", "claude-code", "user", loc, state)
    with pytest.raises(Refused, match="belongs to another user"):
        run("install", "cursor", "project", loc, state)


def test_review_b2_doctor_detects_tampering_with_cursor_entries(loc, state):
    put = functools.partial(ins.install, loc=loc, state=state, binary=hc.binary_argv(), out=print)
    put("cursor", "user")
    path = loc.home / ".cursor" / "hooks.json"

    def check() -> doctor.Check:
        found = {
            c.name: c
            for c in doctor.run(["cursor"], loc=loc, state=state, runner=lambda a: None)[0]
        }
        return found.get("cursor entries") or found["cursor hooks"]

    assert check().ok
    data = json.loads(path.read_text())
    data["hooks"]["beforeShellExecution"][0]["failClosed"] = False
    path.write_text(json.dumps(data))
    assert not check().ok and "changed since install" in check().message
    data["hooks"] = {}
    path.write_text(json.dumps(data))
    tampered = check()
    assert not tampered.ok and "removed" in tampered.message
