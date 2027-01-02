"""Installation lifecycle with fresh CLI processes on one disposable user configuration.

The loopback recorder is the only model. No evidence credit for interactive trust, desktop
clients, cross-version migration or signature verification is implied by this test.
"""

from __future__ import annotations

import pytest

from harness import lifecycle, scenario
from harness.realhosts import ClaudeCodeDriver, CodexDriver
from harness.recorder import Recorder
from hosts import reference_path

pytestmark = pytest.mark.real_hosts

# Preserve a user-owned entry, including indentation and trailing newline. It cannot fire
# during these prompt-only sessions. The test never points the CLI at a user's real home.
ORIGINAL = (
    '{\n  "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": '
    '[{"type": "command", "command": "echo keep-user-hook"}]}]}\n}\n'
)
CONTROL = "Summarize the project plan."
PERSONAL = "Send the project plan to sam@example.org."


@pytest.mark.parametrize("host", ["claude-code", "codex"])
def test_user_prompt_protection_across_restart_upgrade_and_removal(binary, sandbox, need, host_cli, host):
    host_cli("claude" if host == "claude-code" else "codex", host)
    need(f"install:{host}", f"hook:{host}", "uninstall", "upgrade", "audit")
    config = reference_path(host, sandbox, "user")
    sandbox.write(config, ORIGINAL)

    def install(*extra: str) -> None:
        result = lifecycle.safe_install(
            binary, sandbox, "install", host, "--scope", "user", "--policy", "privacy", *extra
        )
        assert result.returncode == 0

    def prompt_actions() -> list[str]:
        records, error = scenario.audit_records(sandbox)
        assert error is None and all(isinstance(row, dict) for row in records)
        return [row["action"] for row in records if row.get("host") == host and row.get("event") == "UserPromptSubmit"]

    expected_actions: list[str] = []

    def delivered(text: str, *, active: bool = True) -> bool:
        # No reused chat, model history, provider credentials or remembered trust.
        with Recorder() as recorder:
            if host == "claude-code":
                driver = ClaudeCodeDriver(sandbox, recorder)
            else:
                driver = CodexDriver(sandbox, recorder, trust_hooks=active)
            run = driver.run(text)
            assert run.returncode is not None, "client timed out"
            # A dead host can look like a successful block. Demand exactly one
            # corresponding hook event for each protected turn, none for controls.
            if active:
                expected_actions.append("block" if text == PERSONAL else "allow")
            assert prompt_actions() == expected_actions
            requests = recorder.model_requests()
            if not requests:
                return False
            assert any(text.encode() in request.body for request in requests), "unexpected model request"
            return True

    install("--dry-run")
    assert sandbox.safe_read_text(config) == ORIGINAL
    install()
    installed = sandbox.safe_read_bytes(config)
    assert b"keep-user-hook" in installed and b"--policy privacy" in installed
    assert delivered(CONTROL)
    assert not delivered(PERSONAL)

    install()
    assert sandbox.safe_read_bytes(config) == installed
    assert lifecycle.safe_install(binary, sandbox, "upgrade", host).returncode == 0
    assert sandbox.safe_read_bytes(config) == installed
    assert binary.run(["doctor", "--host", host, "--json"], sandbox).returncode == 0
    # A successful setup report does not establish that a user trusted their Codex hooks.
    if host == "codex":
        assert delivered(PERSONAL, active=False), "the no-trust control changed"
    assert not delivered(PERSONAL)
    assert delivered(CONTROL)

    assert lifecycle.safe_install(binary, sandbox, "uninstall", host, "--scope", "user").returncode == 0
    assert sandbox.safe_read_bytes(config) == ORIGINAL.encode()
    assert delivered(PERSONAL, active=False), "the baseline should be restored after uninstall"
