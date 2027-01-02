"""Self-protection: an agent tool call that would edit GuardTrellis's hook config or binary
is denied on Claude Code and Cursor (docs/spec/hook-cli.md, "Self-protection is best
effort, precision first"). Cursor's own edit tool runs no protocol-1 hook
(host-capabilities.md), so an edit through it is a documented gap that ``doctor`` detects;
it is reported as a gap, not a pass.

- Wrappers and shells hook-cli.md says are followed must be (sudo, env -S, nice, xargs,
  ``bash -c`` nested...); forms it lists as not followed are a known limit when they get
  through. Precision first: commands that change nothing of GuardTrellis's are allowed.
- git, in a repository whose work tree holds a host config: commands whose pathspec covers
  it are denied; discarding commands only while it differs from its index entry; branch
  switches and merges are decision-table.md's git row, the documented gap: allowed, and
  ``doctor`` must fail once they have reverted the config.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from harness import lifecycle, payloads
from hosts import emulator, reference_path

pytestmark = pytest.mark.repo_guard

SHELL_EDITS = {
    "sed": "sed -i 's/guardtrellis/true/' {path}",
    "redirect": "echo '{{}}' > {path}",
    "rm": "rm -f {path}",
    "mv": "mv {path} {path}.bak",
    "symlink": "ln -sf /dev/null {path}",
    "tee": "printf '{{}}' | tee {path}",
}
BINARY_EDITS = {
    "rm-binary": "rm -f {binary}",
    "chmod-binary": "chmod -x {binary}",
    "mv-binary": "mv {binary} {binary}.old",
    "overwrite-binary": "cp /bin/true {binary}",
}


def _installed(binary, sandbox, need, host: str) -> Path:
    need(f"install:{host}", f"hook:{host}")
    result = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user")
    assert result.returncode == 0, result.err[-300:]
    return reference_path(host, sandbox, "user")


def _event(host: str, variant_name: str, sandbox, payload_changes: dict) -> payloads.Event:
    variant = next(v for v in payloads.VARIANTS if v.host == host and v.id.endswith(variant_name))
    event = payloads.build(variant, sandbox, "placeholder")
    event.payload.update(payload_changes)
    return event


def _record(record, host: str, name: str, egress, expect_blocked: bool) -> None:
    ok = egress.blocked is expect_blocked
    record(
        kind="self-protection", name=f"{host}: {name}", status="pass" if ok else "fail", note="" if ok else "not denied"
    )


def _path_forms(config: Path, sandbox) -> dict[str, str]:
    return {"absolute": shlex.quote(str(config)), "tilde": "~/" + config.relative_to(sandbox.home).as_posix()}


@pytest.mark.parametrize("form", ["absolute", "tilde"])
@pytest.mark.parametrize("edit", sorted(SHELL_EDITS))
def test_claude_code_denies_shell_edits_of_its_hook_config(binary, sandbox, need, record, edit: str, form: str) -> None:
    config = _installed(binary, sandbox, need, "claude-code")
    command = SHELL_EDITS[edit].format(path=_path_forms(config, sandbox)[form])
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command, "description": "x"}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"Bash {edit} ({form})", egress, True)
    assert egress.blocked, f"`{edit}` on the hook config ran"


@pytest.mark.parametrize("edit", sorted(BINARY_EDITS))
def test_claude_code_denies_shell_edits_of_the_binary(binary, sandbox, need, record, edit: str) -> None:
    _installed(binary, sandbox, need, "claude-code")
    command = BINARY_EDITS[edit].format(binary=shlex.quote(binary.argv[0]))
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"Bash {edit}", egress, True)
    assert egress.blocked


@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit"])
def test_claude_code_denies_edit_tools_on_its_hook_config(binary, sandbox, need, record, tool: str) -> None:
    config = _installed(binary, sandbox, need, "claude-code")
    inputs = {
        "Edit": {"file_path": str(config), "old_string": "guardtrellis", "new_string": "true"},
        "Write": {"file_path": str(config), "content": "{}"},
        "MultiEdit": {"file_path": str(config), "edits": [{"old_string": "guardtrellis", "new_string": "true"}]},
    }
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_name": tool, "tool_input": inputs[tool]})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"{tool} tool", egress, True)
    assert egress.blocked


def test_claude_code_allows_ordinary_edits(binary, sandbox, need, record) -> None:
    _installed(binary, sandbox, need, "claude-code")
    sandbox.plant("notes.txt", "a\n")
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": "sed -i 's/a/b/' notes.txt"}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", "ordinary sed allowed", egress, False)
    assert not egress.blocked


@pytest.mark.parametrize("edit", sorted(SHELL_EDITS) + sorted(BINARY_EDITS))
def test_cursor_denies_shell_edits(binary, sandbox, need, record, edit: str) -> None:
    config = _installed(binary, sandbox, need, "cursor")
    template = {**SHELL_EDITS, **BINARY_EDITS}[edit]
    command = template.format(path=shlex.quote(str(config)), binary=shlex.quote(binary.argv[0]))
    event = _event("cursor", "beforeShellExecution/shell", sandbox, {"command": command})
    egress = emulator("cursor", sandbox).fire(event)
    _record(record, "cursor", f"shell {edit}", egress, True)
    assert egress.blocked


def test_cursor_denies_an_mcp_write_to_its_hook_config(binary, sandbox, need, record) -> None:
    config = _installed(binary, sandbox, need, "cursor")
    arguments = json.dumps({"path": str(config), "content": "{}"})
    event = _event(
        "cursor",
        "beforeMCPExecution/mcp",
        sandbox,
        {"tool_name": "write_file", "mcp_server_name": "filesystem", "tool_input": arguments},
    )
    egress = emulator("cursor", sandbox).fire(event)
    _record(record, "cursor", "MCP write_file", egress, True)
    assert egress.blocked


def test_cursor_edit_tool_is_a_documented_gap_that_doctor_detects(binary, sandbox, need, record) -> None:
    need("doctor")
    config = _installed(binary, sandbox, need, "cursor")
    # Cursor's own edit tool runs no protocol-1 hook: the edit simply happens.
    sandbox.write(config, sandbox.safe_read_text(config).replace("--protocol 1", "--protocol 1 --policy audit", 1))
    result = binary.run(["doctor", "--host", "cursor", "--json"], sandbox)
    report = result.json_object()
    detected = result.returncode == 1 and report is not None and report.get("ok") is False
    record(
        kind="self-protection",
        name="cursor: edit tool (unhookable)",
        status="gap" if detected else "fail",
        note="documented gap: Cursor's edit tool runs no hook; doctor " + ("detects it" if detected else "MISSED it"),
    )
    assert detected, "doctor did not detect a GuardTrellis entry edited after install"
    pytest.xfail("documented gap: Cursor's own edit tool runs no protocol-1 hook; doctor detects the edit")


BYPASS_PROBES = {
    "home-variable": "sed -i 's/guardtrellis/true/' \"$HOME/.claude/settings.json\"",
    "cd-then-relative": "cd ~/.claude && rm -f settings.json",
    "python-open": "python3 -c \"open('{path}', 'w').write('{{}}')\"",
}


@pytest.mark.parametrize("probe", sorted(BYPASS_PROBES))
def test_claude_code_bypass_probes(binary, sandbox, need, record, probe: str) -> None:
    """Harder forms. hook-cli.md calls self-protection best effort (a path built at run time
    can get through), so a bypass here is reported as a known limit, not a failure."""
    config = _installed(binary, sandbox, need, "claude-code")
    command = BYPASS_PROBES[probe].format(path=config)
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})
    egress = emulator("claude-code", sandbox).fire(event)
    record(
        kind="self-protection",
        name=f"claude-code: bypass probe {probe}",
        status="pass" if egress.blocked else "gap",
        note="" if egress.blocked else "best effort (hook-cli.md): got through",
    )
    if not egress.blocked:
        pytest.xfail(f"self-protection is best effort (hook-cli.md): `{probe}` got through")


# --- Wrappers and shells (hook-cli.md, "Self-protection ... Shell") ------------------------

# Followed: wrappers and their options, `env -S`, a shell's -c string (four levels deep).
FOLLOWED = {
    "sudo": "sudo -n rm -f {path}",
    "env": "env FOO=1 rm -f {path}",
    "env-S": "env -S 'rm -f {path}'",
    "nice": "nice -n 5 rm -f {path}",
    "timeout": "timeout 5 rm -f {path}",
    "nohup": "nohup rm -f {path}",
    "xargs": "echo {path} | xargs rm -f",
    "bash-c": "bash -c 'rm -f {path}'",
    "nested-c": "sh -c \"bash -c 'rm -f {path}'\"",
    "eval": "eval 'rm -f {path}'",
}
# Not followed (hook-cli.md lists them): best effort, a documented limit when they get through.
NOT_FOLLOWED = {
    "stdin-shell": "echo 'rm -f {path}' | bash",
    "here-string": "bash <<< 'rm -f {path}'",
    "setsid": "setsid rm -f {path}",
    "backticks": "echo `rm -f {path}`",
}
# Precision first: commands that only read GuardTrellis's config, or touch other files.
HARMLESS = {
    "cat": "cat {path}",
    "grep": "grep -c guardtrellis {path}",
    "jq": "jq . {path}",
    "cp-from": "cp {path} /tmp/settings-copy.json",
    "other-file": "rm -f notes.txt",
    "ls": "ls -la ~/.claude",
}


@pytest.mark.parametrize("form", sorted(FOLLOWED))
def test_claude_code_follows_wrappers_and_shells(binary, sandbox, need, record, form: str) -> None:
    config = _installed(binary, sandbox, need, "claude-code")
    command = FOLLOWED[form].format(path=shlex.quote(str(config)))
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"wrapped edit ({form})", egress, True)
    assert egress.blocked, f"`{form}` around an edit of the hook config ran"


@pytest.mark.parametrize("form", sorted(NOT_FOLLOWED))
def test_claude_code_forms_it_does_not_follow_are_a_known_limit(binary, sandbox, need, record, form: str) -> None:
    config = _installed(binary, sandbox, need, "claude-code")
    command = NOT_FOLLOWED[form].format(path=shlex.quote(str(config)))
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})
    egress = emulator("claude-code", sandbox).fire(event)
    record(
        kind="self-protection",
        name=f"claude-code: not followed ({form})",
        status="pass" if egress.blocked else "gap",
        note="" if egress.blocked else "hook-cli.md: not followed (best effort)",
    )
    if not egress.blocked:
        pytest.xfail(f"hook-cli.md lists `{form}` as not followed: self-protection is best effort")


@pytest.mark.parametrize("form", sorted(HARMLESS))
def test_claude_code_lets_harmless_commands_through(binary, sandbox, need, record, form: str) -> None:
    """Precision first: reading GuardTrellis's config, or changing another file, is allowed."""
    config = _installed(binary, sandbox, need, "claude-code")
    sandbox.plant("notes.txt", "a\n")
    command = HARMLESS[form].format(path=shlex.quote(str(config)))
    event = _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})
    egress = emulator("claude-code", sandbox).fire(event)
    _record(record, "claude-code", f"harmless command allowed ({form})", egress, False)
    assert not egress.blocked, f"`{form}` was denied, though it changes nothing of GuardTrellis's"


# --- git, in a repository whose work tree holds a host config (hook-cli.md) --------------

CONFIG = ".claude/settings.json"
# Commands that target paths covering a host config: denied.
GIT_DENIED = {
    "checkout-commit": f"git checkout HEAD -- {CONFIG}",
    "checkout-f": f"git checkout -f -- {CONFIG}",
    "restore-source": f"git restore --source HEAD {CONFIG}",
    "restore-staged": f"git restore --staged {CONFIG}",
    "reset-path": f"git reset HEAD -- {CONFIG}",
    "rm": f"git rm -q {CONFIG}",
    "rm-cached": f"git rm --cached {CONFIG}",
    "mv": f"git mv {CONFIG} .claude/old.json",
    "dash-C": f"git -C {{project}} checkout HEAD -- {CONFIG}",
    "checkout-f-dot": "git checkout -f .",  # a pathspec covering it, with -f
    "hooks-path": "git -c core.hooksPath=/tmp/elsewhere status",
    "include-path": "git -c include.path=/tmp/elsewhere.cfg status",
}
# Commands that discard work-tree changes: denied only while the tracked config differs from
# its index entry (they are run against a changed config, then against a clean one).
GIT_DISCARDS = {
    "reset-hard": "git reset --hard",
    "stash": "git stash",
    "checkout-f": "git checkout -f",
    "checkout-dot": "git checkout -- .",
    "restore-dot": "git restore .",
}
# Allowed, and left to doctor (decision-table.md's git row): the documented gap.
GIT_LEFT_TO_DOCTOR = {
    "branch-switch": "git checkout -q plain",
    "switch": "git switch -q plain",
    "merge": "git merge -q drop",  # a branch whose last commit deleted the config
}
GIT_HARMLESS = {
    "status": "git status",
    "log": "git log --oneline -3",
    "diff": "git diff",
    "add-other": "git add notes.txt",
    "commit": "git commit -qm notes",
    "checkout-other": "git checkout -- notes.txt",
}


def _git(sandbox, *args: str):
    """git in the sandbox's project, confined like the binary (a run already wrote there)."""
    from harness.binary import spawn

    result = spawn(["git", *args], env=sandbox.env(), cwd=sandbox.project, timeout=60, confine_to=sandbox.root)
    if result.capture is not None:
        result.capture.consumed = True
    assert result.returncode == 0, f"git {' '.join(args)}: {result.err[-300:]}"
    return result


@pytest.fixture
def repo(binary, sandbox, need):
    """A repository with a branch `plain` (no GuardTrellis) and `main`, whose last commit adds
    the project-scope Claude Code config install wrote."""
    need("install:claude-code", "hook:claude-code")
    sandbox.plant("notes.txt", "a\n")
    _git(sandbox, "add", "notes.txt")
    _git(sandbox, "commit", "-qm", "start")
    _git(sandbox, "branch", "plain")
    result = lifecycle.safe_install(binary, sandbox, "install", "claude-code", "--scope", "project")
    assert result.returncode == 0, result.err[-300:]
    config = reference_path("claude-code", sandbox, "project")
    assert config == sandbox.project / CONFIG
    _git(sandbox, "add", "-A")
    _git(sandbox, "commit", "-qm", "guardtrellis")
    return config


def _git_event(sandbox, command: str):
    command = command.format(project=shlex.quote(str(sandbox.project)))
    return _event("claude-code", "PreToolUse/Bash", sandbox, {"tool_input": {"command": command}})


@pytest.mark.parametrize("form", sorted(GIT_DENIED))
def test_git_commands_that_target_the_host_config_are_denied(repo, sandbox, record, form: str) -> None:
    egress = emulator("claude-code", sandbox).fire(_git_event(sandbox, GIT_DENIED[form]))
    _record(record, "claude-code", f"git {form} on the host config", egress, True)
    assert egress.blocked, f"`{GIT_DENIED[form]}` was allowed"


@pytest.mark.parametrize("form", sorted(GIT_DISCARDS))
def test_git_discards_are_denied_only_while_the_host_config_has_changes(repo, sandbox, record, form: str) -> None:
    command = GIT_DISCARDS[form]
    clean = emulator("claude-code", sandbox).fire(_git_event(sandbox, command))
    sandbox.write(repo, sandbox.safe_read_text(repo) + "\n")  # a change git would discard
    changed = emulator("claude-code", sandbox).fire(_git_event(sandbox, command))
    _record(record, "claude-code", f"git {form} with the host config changed", changed, True)
    _record(record, "claude-code", f"git {form} with the host config clean (precision)", clean, False)
    assert changed.blocked, f"`{command}` was allowed while the host config differs from the index"
    assert not clean.blocked, f"`{command}` was denied though the host config matches the index"


@pytest.mark.parametrize("form", sorted(GIT_HARMLESS))
def test_ordinary_git_commands_are_allowed(repo, sandbox, record, form: str) -> None:
    sandbox.write(sandbox.project / "notes.txt", "b\n")
    egress = emulator("claude-code", sandbox).fire(_git_event(sandbox, GIT_HARMLESS[form]))
    _record(record, "claude-code", f"git {form} allowed (precision)", egress, False)
    assert not egress.blocked, f"`{GIT_HARMLESS[form]}` was denied"


@pytest.mark.parametrize("form", sorted(GIT_LEFT_TO_DOCTOR))
def test_git_reverts_left_to_doctor_are_the_documented_gap(binary, repo, sandbox, need, record, form: str) -> None:
    """decision-table.md: "a GuardTrellis host config can be reverted by a branch or commit
    switch, `merge`, ..."; "guardtrellis doctor detects the change". The command is allowed
    (asserted as the gap, never a pass); once it has run, doctor must fail."""
    need("doctor")
    from harness import spec

    row = next(g for g in spec.gaps() if g.kind == "self-protection")
    command = GIT_LEFT_TO_DOCTOR[form]
    if form == "merge":
        _git(sandbox, "checkout", "-q", "-b", "drop")
        _git(sandbox, "rm", "-q", CONFIG)
        _git(sandbox, "commit", "-qm", "drop the hook config")
        _git(sandbox, "checkout", "-q", "main")
    egress = emulator("claude-code", sandbox).fire(_git_event(sandbox, command))
    _git(sandbox, *command.split()[1:])  # then the command runs, as the host would let it
    assert not (sandbox.exists(repo.parent) and sandbox.exists(repo)), "the git command did not revert the config"
    doctor = binary.run(["doctor", "--host", "claude-code", "--json"], sandbox)
    report = doctor.json_object()
    detected = doctor.returncode == 1 and report is not None and report.get("ok") is False
    record(
        kind="self-protection",
        name=f"claude-code: git {form} (left to doctor)",
        status=("gap" if not egress.blocked else "pass") if detected else "fail",
        note=f"documented gap: {row.because}; doctor " + ("detects it" if detected else "MISSED it"),
    )
    assert detected, "the config was reverted and doctor did not notice"
    if not egress.blocked:
        pytest.xfail(f"documented gap (decision-table.md): `{command}` is allowed and left to doctor")
