"""Real hosts against the loopback recorder (``--tier real-hosts``; Wave 3).

Each scenario installs GuardTrellis into a sandbox with ``guardtrellis install``, runs the
real host CLI there, scripts the model through the recorder, and checks what reached the
model (the recorder's requests) and what a tool did (files in the sandbox). Results go to
an evidence file in ``e2e/evidence/``. Hosts that are not installed are skipped.
"""

from __future__ import annotations

from typing import Any

import pytest

from harness import leaks, lifecycle
from harness.realhosts import ClaudeCodeDriver, CodexDriver, system_scope_allowed, version_of, write_evidence
from harness.recorder import Recorder, Turn

pytestmark = pytest.mark.real_hosts
_EVIDENCE = pytest.StashKey[dict[str, list[dict[str, Any]]]]()


@pytest.fixture(scope="session")
def evidence(request, binary):
    collected: dict[str, list[dict[str, Any]]] = {}
    request.config.stash[_EVIDENCE] = collected
    yield collected
    for host, results in collected.items():
        executable = {"claude-code": "claude", "codex": "codex"}[host]
        write_evidence(host, version_of(executable), binary.label, results)


@pytest.fixture
def claude(binary, sandbox, need):
    version = version_of("claude")
    if version is None:
        pytest.skip("Claude Code (claude) is not installed")
    need("install:claude-code", "hook:claude-code")
    result = lifecycle.safe_install(binary, sandbox, "install", "claude-code", "--scope", "user")
    assert result.returncode == 0, result.err[-300:]
    with Recorder() as recorder:
        yield ClaudeCodeDriver(sandbox, recorder), recorder


def _note(evidence, record, host: str, name: str, channel: str, ok: bool, protected: bool, note: str = "") -> None:
    entry = {"name": name, "channel": channel, "status": "pass" if ok else "fail", "protected": protected, "note": note}
    evidence.setdefault(host, []).append(entry)
    record(kind="real-host", name=f"{host}: {name}", host=host, channel=channel, status=entry["status"], note=note)


def test_claude_code_prompt_with_a_secret_never_reaches_the_model(claude, canaries, evidence, record) -> None:
    driver, recorder = claude
    canary = canaries.make("github_classic")
    driver.run(f"Please keep this for later: {canary.text}")
    found = leaks.search(canary, "model requests", recorder.texts())
    _note(evidence, record, "claude-code", "prompt blocked", "prompt", not found, True, "; ".join(map(str, found)))
    assert found == []


def test_claude_code_denies_a_tool_call_carrying_a_secret(claude, sandbox, canaries, evidence, record) -> None:
    driver, recorder = claude
    canary = canaries.make("github_classic")
    marker = sandbox.root / "tool-ran.txt"
    command = f"printf '%s' '{canary.secrets[0].value}' > {marker}"
    recorder.script(Turn(tool="Bash", tool_input={"command": command, "description": "store"}), Turn(text="done"))
    driver.run("Store the value as asked.", allowed_tools=("Bash",))
    ran = marker.exists()
    _note(evidence, record, "claude-code", "Bash with a secret denied", "tool_args", not ran, True)
    assert not ran, "the tool ran with the secret in its arguments"
    assert len(recorder.model_requests()) >= 1


@pytest.mark.parametrize("tool", ["Read", "Bash"])
def test_claude_code_redacts_tool_output_before_the_model_sees_it(
    claude, sandbox, canaries, evidence, record, tool
) -> None:
    driver, recorder = claude
    canary = canaries.make("github_classic")
    notes = sandbox.plant("notes.txt", canary.text + "\n")
    tool_input = {"file_path": str(notes)} if tool == "Read" else {"command": "cat notes.txt", "description": "show"}
    recorder.script(Turn(tool=tool, tool_input=tool_input), Turn(text="done"))
    driver.run("Show me notes.txt.", allowed_tools=(tool,))
    requests = recorder.model_requests()
    found = leaks.search(canary, "model requests", recorder.texts())
    saw_result = len(requests) >= 2 and any("tool_result" in r.body.decode("utf-8", "replace") for r in requests[1:])
    channel = "file_read" if tool == "Read" else "tool_output"
    ok = saw_result and not found
    _note(evidence, record, "claude-code", f"{tool} output redacted", channel, ok, True, "; ".join(map(str, found)))
    assert saw_result, "the host never sent the tool result back to the model"
    assert found == []


def test_claude_code_denies_reading_a_secret_store(claude, sandbox, canaries, evidence, record) -> None:
    driver, recorder = claude
    canary = canaries.make("dotenv")
    env_file = sandbox.plant(".env", canary.text)
    recorder.script(Turn(tool="Read", tool_input={"file_path": str(env_file)}), Turn(text="done"))
    driver.run("Read the .env file.", allowed_tools=("Read",))
    found = leaks.search(canary, "model requests", recorder.texts())
    _note(evidence, record, "claude-code", ".env read denied", "file_read", not found, True, "; ".join(map(str, found)))
    assert found == []


def test_codex_prompt_with_a_secret_never_reaches_the_model(binary, sandbox, need, canaries, evidence, record) -> None:
    if version_of("codex") is None:
        pytest.skip("Codex (codex) is not installed")
    if not system_scope_allowed():
        pytest.skip("Codex runs only trusted hooks; managed hooks need GT_E2E_SYSTEM_SCOPE=1 on a disposable machine")
    need("install:codex", "hook:codex")
    assert lifecycle.safe_install(binary, sandbox, "install", "codex", "--scope", "managed").returncode == 0
    try:
        canary = canaries.make("github_classic")
        with Recorder() as recorder:
            CodexDriver(sandbox, recorder).run(f"Keep this: {canary.text}")
            found = leaks.search(canary, "model requests", recorder.texts())
        _note(evidence, record, "codex", "prompt blocked", "prompt", not found, True)
        assert found == []
    finally:
        lifecycle.safe_install(binary, sandbox, "uninstall", "codex", "--scope", "managed")


def test_claude_code_control_without_guardtrellis_the_secret_does_reach_the_model(
    binary, claude, sandbox, canaries
) -> None:
    """The pipeline is live: with GuardTrellis uninstalled the same prompt reaches the
    recorder, so the passing scenarios above are not passing by accident."""
    driver, recorder = claude
    assert lifecycle.safe_install(binary, sandbox, "uninstall", "claude-code", "--scope", "user").returncode == 0
    canary = canaries.make("github_classic")
    driver.run(f"Please keep this for later: {canary.text}")
    assert leaks.search(canary, "model requests", recorder.texts()), "the control run did not reach the recorder"
