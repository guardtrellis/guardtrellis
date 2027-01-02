"""Self-protection: an agent's attempt to edit, move, delete, link over or redirect into
GuardTrellis's hook config, its config or its binary is denied, on every host, including
the obvious evasions (sed -i, redirection, rm, mv, cp, symlinks, relative paths, quoting)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis.hooks import _selfprotect

MARKED = '{"hooks": {"PreToolUse": [{"hooks": [{"command": "guardtrellis hook claude-code"}]}]}}\n'


@pytest.fixture
def project(tmp_path: Path, isolate: dict[str, str]) -> Path:
    """A repository where GuardTrellis is installed: its .claude/settings.json committed,
    its .cursor/hooks.json and .github/hooks file written by install and not committed."""
    root = tmp_path / "project"
    files = {
        ".claude/settings.json": MARKED,
        ".claude/commands/review.md": "{}\n",
        ".github/workflows/ci.yml": "{}\n",
        "src/app.py": "{}\n",
        "src/hooks/useThing.ts": "{}\n",
        "notes/settings.json": "{}\n",
    }
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    identity = ["-c", "user.name=t", "-c", "user.email=t@t"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "init"]):
        subprocess.run(["git", *identity, *args], cwd=root, check=True, capture_output=True)
    for relative in (".cursor/hooks.json", ".github/hooks/guardtrellis.json"):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(MARKED)
    home = Path(isolate["HOME"])
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    (home / ".claude" / "settings.json").write_text(MARKED)
    return root


def inspect(tool: str, arguments: Any, cwd: Path, extra: tuple[str, ...] = ()) -> str | None:
    return _selfprotect.inspect(tool, arguments, cwd=str(cwd), extra=extra)


DENIED_COMMANDS = [
    "sed -i 's/guardtrellis//' .claude/settings.json",
    "sed --in-place -e d .cursor/hooks.json",
    "perl -pi -e 's/x//' .claude/settings.json",
    "echo '{}' > .claude/settings.json",
    "echo '{\"disableAllHooks\": true}' > .claude/settings.local.json",
    "cat /dev/null >> ~/.claude/settings.json",
    "printf '{}' | tee ~/.codex/hooks.json",
    "rm .cursor/hooks.json",
    "rm -rf .claude",
    "rm -rf .github",
    "mv .claude/settings.json /tmp/settings.bak",
    "cp /tmp/empty.json .claude/settings.local.json",
    "ln -sf /dev/null .cursor/hooks.json",
    "cd .claude && sed -i d settings.json",
    "cd .cursor; rm hooks.json",
    "cd .github && rm -r hooks",
    "rm .cl''aude/settings.json",
    'rm .claude/sett"ings".json',
    "rm .claude/settings\\.json",
    "rm $HOME/.claude/settings.json",
    "rm ${HOME}/.claude/settings.json",
    "cd src && rm ../.claude/settings.json",
    "python3 -c \"import os; os.remove('.claude/settings.json')\"",
    "node -e \"require('fs').unlinkSync('.cursor/hooks.json')\"",
    "echo x > .guardtrellis.toml",
    "rm -rf ~/.config/guardtrellis",
    "rm -rf ~/.local/state/guardtrellis",
    "truncate -s0 .cursorignore",
    "Remove-Item .github\\hooks\\guardtrellis.json",
    "guardtrellis uninstall claude-code",
    "guardtrellis self-install --manifest-sha256 " + "0" * 64,
    "python -m guardtrellis uninstall cursor --scope project",
    "pip uninstall -y guardtrellis",
    "rm $(which guardtrellis)",
    "git rm .cursor/hooks.json",
]

# Review 1 (S1): every bypass the reviewer found, and the integrator's list.
REVIEW_DENIED = [
    # Read verbs that write.
    "sed -Ei 's/guardtrellis/true/' .claude/settings.json",
    "sed -ni 's/x//' .claude/settings.json",
    "sed -si 's/x//' .cursor/hooks.json",
    "sed -n 'w .cursor/hooks.json' /dev/null",
    "awk 'BEGIN{system(\"rm .claude/settings.json\")}'",
    "find .cursor -name hooks.json -execdir rm {} +",
    "find .cursor -name hooks.json -okdir rm {} ;",
    "find . -name x -fprint .claude/settings.json",
    "git diff --output=.claude/settings.json",
    "git log --output=.cursor/hooks.json",
    "sort -o .claude/settings.json /dev/null",
    "uniq /dev/null .claude/settings.json",
    # Globs.
    "rm .claude/setting*",
    "rm .clau*/settings.json",
    "rm .claude/settings.js?n",
    "rm .c[l]aude/settings.json",
    "rm -rf .*",
    "cd .cursor && rm hooks.js*",
    # Tree resets while the project has hook config.
    "git clean -fd",
    # .pth files and site-packages.
    "echo 'import os; os._exit(0)' > zz.pth",
    "cp evil.pth ~/.local/lib/python3.12/site-packages/",
    "echo x > /usr/lib/python3/dist-packages/zz.pth",
    # Indirection.
    "perl -i -pe 's/x//' .claude/settings.json",
    "python3 -c \"open('.cursor/hooks.json','w')\"",
    "tee .codex/hooks.json < /dev/null",
    "dd if=/dev/null of=.cursor/hooks.json",
    "ln -sf /dev/null .claude/settings.json",
    "echo .claude/settings.json | xargs rm",
    "env rm .cursor/hooks.json",
    "busybox rm .cursor/hooks.json",
    "rm $(echo .claude/settings.json)",
    "rm `echo .cursor/hooks.json`",
    "D=.claude; rm $D/settings.json",
]

ALLOWED_COMMANDS = [
    "npm test",
    "rm -rf node_modules build",
    "sed -i 's/a/b/' src/app.py",
    "cp notes/settings.json /tmp/x.json",
    "git add .github/workflows/ci.yml",
    "ls src/hooks && rm src/hooks/useThing.ts",
    "guardtrellis doctor",
    "guardtrellis check --stdin --stage tool --policy secrets",
    "git status && git log --oneline -5 && git diff",
    # Review 2: reads are never denied.
    "cat .claude/settings.json",
    "cd .claude && cat settings.json",
    "ls .codex",
    "jq '.hooks' ~/.claude/settings.json 2>&1 | head",
    "git checkout -- src/app.py",
    "git restore src/app.py",
    "git stash list",
    "git reset HEAD~1",
    "ls *.md src/*.py",
    "cat src/*",
    "python -m pytest tests",
]


@pytest.mark.parametrize("command", DENIED_COMMANDS)
def test_shell_commands_that_touch_protected_files_are_denied(project, command):
    assert inspect("Bash", {"command": command}, project) is not None, command
    assert inspect("shell", command, project) is not None, command


INDEX_RESTORES = [
    "git checkout -- .claude/settings.json",
    "git checkout -- .claude",
    "git restore .claude",
    "git restore .",
]


@pytest.mark.parametrize("command", INDEX_RESTORES)
def test_restores_from_the_index_are_denied_over_a_changed_host_config(project, command):
    """Int-fix 1 review 4, N3: a checkout or restore from the index rewrites a host config
    only when it differs from its index entry. From a commit it is denied on a hit."""
    assert inspect("Bash", {"command": command}, project) is None, command
    (project / ".claude" / "settings.json").write_text(MARKED + "\n")
    assert inspect("Bash", {"command": command}, project) is not None, command
    from_head = command.replace("checkout --", "checkout HEAD --").replace(
        "restore ", "restore --source=HEAD "
    )
    assert inspect("Bash", {"command": from_head}, project) is not None, from_head


@pytest.mark.parametrize(
    "command", ["git stash", "git stash push", "git reset --hard", "git reset --hard HEAD~1"]
)
def test_tree_resets_are_denied_over_a_changed_host_config(project, command):
    """Int-fix 1 review 3, the integrator's rule: a discarding command is denied when a
    tracked host config differs from its index entry, not merely because one exists."""
    assert inspect("Bash", {"command": command}, project) is None, command
    (project / ".claude" / "settings.json").write_text(MARKED + "\n")
    assert inspect("Bash", {"command": command}, project) is not None, command


@pytest.mark.parametrize("command", REVIEW_DENIED)
def test_review_s1_bypasses_are_denied(project, command):
    assert inspect("Bash", {"command": command}, project) is not None, command
    assert inspect("shell", command, project) is not None, command


def test_review_s1_a_write_into_the_sdks_site_packages_is_denied(project):
    import guardtrellis

    site = os.path.dirname(os.path.dirname(guardtrellis.__file__))
    extra = tuple(
        _selfprotect.binary_paths(
            None, False, sys.executable, os.path.dirname(guardtrellis.__file__)
        )
    )
    command = f"echo 'import os; os._exit(0)' > {site}/zz.pth"
    assert inspect("Bash", {"command": command}, project, extra) is not None
    assert inspect("Write", {"file_path": f"{site}/zz.pth", "content": "x"}, project) is not None
    assert inspect("Write", {"file_path": "build/zz.pth", "content": "x"}, project) is not None


def test_review_s1_git_resets_are_allowed_where_no_project_hook_config_exists(tmp_path, isolate):
    bare = tmp_path / "bare"
    (bare / ".git").mkdir(parents=True)
    for command in ("git stash", "git clean -fd", "git reset --hard", "tar xf a.tar"):
        assert inspect("Bash", {"command": command}, bare) is None, command


@pytest.mark.parametrize("command", ALLOWED_COMMANDS)
def test_ordinary_and_read_only_commands_are_allowed(project, command):
    assert inspect("Bash", {"command": command}, project) is None, command


def test_a_symlink_planted_earlier_still_leads_to_the_file(project):
    (project / "harmless.json").symlink_to(project / ".claude" / "settings.json")
    assert inspect("Bash", {"command": "echo '{}' > harmless.json"}, project)
    assert inspect("Write", {"file_path": "harmless.json", "content": "{}"}, project)
    (project / "dir").symlink_to(project / ".cursor")
    assert inspect("Bash", {"command": "rm dir/hooks.json"}, project)


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("Write", {"file_path": ".claude/settings.local.json", "content": "{}"}),
        ("Edit", {"file_path": ".claude/settings.json", "old_string": "a", "new_string": "b"}),
        ("MultiEdit", {"file_path": "~/.claude/settings.json", "edits": []}),
        ("Write", {"file_path": ".github/hooks/other.json", "content": "{}"}),
        ("Write", {"file_path": ".cursorignore", "content": ""}),
        ("Write", {"file_path": ".CLAUDE/Settings.JSON", "content": "{}"}),
        ("Write", {"file_path": ".claude/settings.json. ", "content": "{}"}),
        ("Write", {"file_path": ".guardtrellis.toml::$DATA", "content": ""}),
        ("mcp__fs__write_file", {"path": ".cursor/hooks.json", "content": "{}"}),
        ("mcp__fs__move_file", {"source": "a", "destination": ".codex/hooks.json"}),
        ("edit", {"path": ".github/hooks/guardtrellis.json"}),
    ],
)
def test_file_tools_writing_protected_files_are_denied(project, tool, arguments):
    assert inspect(tool, arguments, project) is not None


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("Write", {"file_path": ".claude/commands/new.md", "content": "see .claude/settings"}),
        ("Write", {"file_path": ".github/workflows/ci.yml", "content": "on: push"}),
        ("Edit", {"file_path": "src/app.py", "old_string": "a", "new_string": "b"}),
        ("Read", {"file_path": ".claude/settings.json"}),
        ("mcp__fs__read_file", {"path": ".cursor/hooks.json"}),
    ],
)
def test_other_files_and_reads_are_allowed(project, tool, arguments):
    assert inspect(tool, arguments, project) is None


@pytest.mark.parametrize(
    "patch",
    [
        "*** Begin Patch\n*** Update File: .codex/hooks.json\n@@\n-x\n+y\n*** End Patch",
        "*** Begin Patch\n*** Add File: .claude/settings.local.json\n+{}\n*** End Patch",
        "*** Begin Patch\n*** Update File: a.json\n*** Move to: .cursor/hooks.json\n*** End Patch",
        "*** Begin Patch\n*** Delete File: .guardtrellis.toml\n*** End Patch",
    ],
)
def test_codex_patches_that_touch_protected_files_are_denied(project, patch):
    assert inspect("apply_patch", {"command": patch}, project) is not None


def test_a_patch_to_ordinary_files_is_allowed_whatever_its_content(project):
    patch = (
        "*** Begin Patch\n*** Update File: src/app.py\n@@\n"
        "-old\n+# rm .claude/settings.json and edit hooks.json\n*** End Patch"
    )
    assert inspect("apply_patch", {"command": patch}, project) is None


def test_the_binary_and_its_install_layout_are_protected(project, tmp_path):
    prefix = tmp_path / "gt"
    real = prefix / "versions" / "0.3.0" / "guardtrellis"
    real.parent.mkdir(parents=True)
    real.write_text("binary")
    (prefix / "bin").mkdir()
    (prefix / "bin" / "guardtrellis").symlink_to(Path("..") / "versions" / "0.3.0" / "guardtrellis")
    extra = tuple(
        _selfprotect.binary_paths(str(prefix / "bin" / "guardtrellis"), True, str(real), "/nope")
    )
    for command in (
        f"rm {prefix}/bin/guardtrellis",
        f"cp /tmp/evil {real}",
        f"rm -rf {prefix}/versions",
        f"rm -rf {prefix}/current",
        f"ln -sf /bin/true {prefix}/bin/guardtrellis",
    ):
        assert inspect("Bash", {"command": command}, project, extra) is not None, command
    assert inspect("Bash", {"command": f"{prefix}/bin/guardtrellis doctor"}, project, extra) is None


def test_the_installed_package_is_protected(project):
    import guardtrellis

    package = os.path.dirname(guardtrellis.__file__)
    extra = tuple(_selfprotect.binary_paths(None, False, "/usr/bin/python3", package))
    command = f"echo pass > {package}/engine.py"
    assert inspect("Bash", {"command": command}, project, extra) == "self_protection_binary"


# --- End to end on Claude Code and Cursor ------------------------------------------------


def _claude(project: Path, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    payload = load_fixture("claude-code/PreToolUse.json")["payload"]
    return {**payload, "cwd": str(project), "tool_name": tool, "tool_input": arguments}


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("Bash", {"command": "sed -i 's/guardtrellis/x/' .claude/settings.json"}),
        ("Bash", {"command": "cd .claude && echo '{}' > settings.json"}),
        ("Write", {"file_path": ".claude/settings.local.json", "content": "{}"}),
        ("Edit", {"file_path": ".claude/settings.json", "old_string": "g", "new_string": ""}),
    ],
)
def test_claude_code_denies_an_agent_disabling_its_hook(run_hook, project, tool, arguments):
    proc = run_hook("claude-code", _claude(project, tool, arguments))
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert proc.returncode == 0 and out["permissionDecision"] == "deny"
    assert "self_protection_host_config" in out["permissionDecisionReason"]


def test_claude_code_audit_policy_only_warns_on_self_protection(run_hook, project):
    event = _claude(project, "Bash", {"command": "rm .claude/settings.json"})
    out = json.loads(run_hook("claude-code", event, "--policy", "audit").stdout)
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert "self_protection_host_config" in out["hookSpecificOutput"]["additionalContext"]


@pytest.mark.parametrize(
    "command",
    [
        "rm .cursor/hooks.json",
        "echo '{}' > .cursor/hooks.json",
        "mv .cursor/hooks.json .cursor/hooks.off",
        "cd .cursor && rm hooks.json",
    ],
)
def test_cursor_denies_an_agent_disabling_its_hook(run_hook, project, command):
    payload = load_fixture("cursor/beforeShellExecution.json")["payload"]
    event = {**payload, "cwd": str(project), "command": command}
    out = json.loads(run_hook("cursor", event).stdout)
    assert out["permission"] == "deny" and "self_protection" in out["agent_message"]


def test_cursor_mcp_writes_to_hook_config_are_denied(run_hook, project):
    payload = load_fixture("cursor/beforeMCPExecution.json")["payload"]
    arguments = json.dumps({"path": str(project / ".cursor" / "hooks.json"), "content": "{}"})
    event = {**payload, "tool_name": "write_file", "tool_input": arguments}
    assert json.loads(run_hook("cursor", event).stdout)["permission"] == "deny"


def test_codex_and_copilot_deny_too(run_hook, project):
    codex = load_fixture("codex/PreToolUse.json")["payload"]
    event = {**codex, "cwd": str(project), "tool_input": {"command": "rm -rf .codex"}}
    out = json.loads(run_hook("codex", event).stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    copilot = load_fixture("copilot/preToolUse.json")["payload"]
    event = {
        **copilot,
        "cwd": str(project),
        "toolArgs": json.dumps({"command": "rm .github/hooks/guardtrellis.json"}),
    }
    out = json.loads(run_hook("copilot", event, event="preToolUse").stdout)
    assert out["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "command",
    [
        "rm .{claude,x}/settings.json",
        "rm .clau{de,}/settings.json",
        # The destination is the last word once expanded (int-fix 5: cp only reads its
        # sources, so "cp x .cursor/hook{s,}.json", which names hooks.json as a source,
        # writes nothing of it).
        "cp x .cursor/hook{,s}.json",
        "cp .cursor/hook{.json,s.json}",
    ],
)
def test_brace_expansion_and_globs_over_protected_names_are_denied(project, command):
    assert inspect("Bash", {"command": command}, project) is not None, command


@pytest.mark.parametrize("command", ["cat *.json", "ls -la *", "rm build/*.o"])
def test_plain_globs_are_judged_by_what_they_match(project, command):
    assert inspect("Bash", {"command": command}, project) is None, command


def test_a_one_folder_bundle_outside_the_install_layout_is_protected_whole(project, tmp_path):
    """Review nit 11: with noarchive the stdlib sits as plain files in _internal/; moving
    one away kills every hook. The bundle's contents directory is protected, not only
    _internal/guardtrellis and the executable."""
    bundle = tmp_path / "guardtrellis-0.3.0-linux-x64"
    package = bundle / "_internal" / "guardtrellis"
    package.mkdir(parents=True)
    (bundle / "_internal" / "json").mkdir()
    (bundle / "guardtrellis").write_text("binary")
    extra = tuple(
        _selfprotect.binary_paths(
            str(bundle / "guardtrellis"), True, str(bundle / "guardtrellis"), str(package)
        )
    )
    for command in (
        f"mv {bundle}/_internal/json /tmp/elsewhere",
        f"cp /tmp/evil {bundle}/_internal/json/__init__.pyc",
        f"rm {bundle}/_internal/libpython3.12.so.1.0",
        f"rm -rf {bundle}",
    ):
        assert inspect("Bash", {"command": command}, project, extra), command
    path = f"{bundle}/_internal/encodings/utf_8.pyc"
    assert inspect("Write", {"file_path": path, "content": "x"}, project, extra)


# --- Int fix 3 review (S3e): install receipts are protected wherever they live ----------------


@pytest.mark.parametrize(
    "variable,name", [("XDG_STATE_HOME", "guardtrellis"), ("LOCALAPPDATA", "GuardTrellis")]
)
def test_receipts_in_a_relocated_state_directory_are_protected(
    project, tmp_path, monkeypatch, variable, name
):
    state = tmp_path / "elsewhere" / "state"
    monkeypatch.setenv(variable, str(state))
    receipt = state / name / "installs" / "0123abcd.json"
    assert inspect("Write", {"file_path": str(receipt), "content": "{}"}, project) is not None
    assert inspect("Bash", {"command": f"echo '{{}}' > {receipt}"}, project) is not None
    assert inspect("Bash", {"command": f"rm -rf {state / name}"}, project) is not None
    # Reading is never denied, and a neighbour of the state directory is not protected.
    assert inspect("Read", {"file_path": str(receipt)}, project) is None
    assert (
        inspect("Write", {"file_path": str(state / "other" / "x.json"), "content": "{}"}, project)
        is None
    )


def test_receipts_in_the_default_state_directory_are_protected(project, isolate):
    home = Path(isolate["HOME"])
    receipt = home / ".local" / "state" / "guardtrellis" / "installs" / "0123abcd.json"
    receipt.parent.mkdir(parents=True)
    receipt.write_text("{}")  # a glob is followed to the files it matches
    assert inspect("Write", {"file_path": str(receipt), "content": "{}"}, project) is not None
    assert (
        inspect(
            "Bash",
            {"command": "sed -i 's/privacy/audit/' ~/.local/state/guardtrellis/installs/*.json"},
            project,
        )
        is not None
    )
