"""Claude Code through the arm's plugin route (WS2.1), against the loopback recorder
(``python e2e/run.py --tier real-hosts -k plugin``). Moved here from the arms'
tests/arms/e2e_drivers.

Instead of `guardtrellis install claude-code`, each scenario installs the arm as a user does:
`claude plugin marketplace add arms/claude-code` and `claude plugin install
guardtrellis@guardtrellis` in the sandbox's home, with the binary under test at delivery's
stable path in the sandbox (`$XDG_DATA_HOME/guardtrellis/bin/guardtrellis`, a two-line wrapper
that execs it). The plugin's hooks then find it as the shell expands that path. Scenarios
mirror test_real_hosts.py's Claude Code ones, with their positive controls, plus: install
refuses while the plugin is enabled (one route), and with the binary missing the plugin's
hooks fail closed. Results go to the claude-code plugin-route evidence file, with the
SHA-256 of the arm files the route reads.
"""

from __future__ import annotations

import json
import shlex
import shutil
from typing import Any

import pytest

from harness import E2E_ROOT, leaks, lifecycle
from harness.realhosts import ClaudeCodeDriver, _host_run, arm_digests, version_of, write_evidence
from harness.recorder import Recorder, Turn

pytestmark = pytest.mark.real_hosts
MARKETPLACE = E2E_ROOT.parent / "arms" / "claude-code"
BENIGN = "The build passed and the README needs a new section."
UNCHECKED = "outside-write check unchecked: the host's own writes cannot be told from its hooks'"
NETWORK = "network-leak check not covered: real-host runs keep the network the CLI needs"


# The arm's files the plugin route reads: their digests go into the evidence, beside the
# binary's identity, which covers the SDK only (review 1, N3).
ARM_FILES = (
    "arms/claude-code/.claude-plugin/marketplace.json",
    "arms/claude-code/plugin/.claude-plugin/plugin.json",
    "arms/claude-code/plugin/hooks/hooks.json",
)


@pytest.fixture(scope="session")
def evidence(request, binary):
    collected: list[dict[str, Any]] = []
    yield collected
    if collected:
        write_evidence(
            "claude-code",
            version_of("claude"),
            binary.label,
            collected,
            binary_version=(binary.version_info or {}).get("version"),
            binary_identity=binary.identity(),
            route="plugin",
            arm_files=arm_digests(*ARM_FILES),
        )


def _stable_path(sandbox):
    return sandbox.xdg("data") / "guardtrellis" / "bin" / "guardtrellis"


def _put_binary(sandbox, binary) -> None:
    path = _stable_path(sandbox)
    sandbox.safe_mkdir(path.parent)
    sandbox.write(path, "#!/bin/sh\nexec " + shlex.join(binary.argv) + ' "$@"\n', mode=0o755)


@pytest.fixture
def plugin(binary, sandbox, need, host_cli):
    host_cli("claude", "Claude Code")
    need("hook:claude-code", "install:claude-code")
    assert (MARKETPLACE / ".claude-plugin" / "marketplace.json").is_file()  # fs-ok: the checkout's arm, read only
    _put_binary(sandbox, binary)
    env = sandbox.env({"DISABLE_AUTOUPDATER": "1", "DISABLE_TELEMETRY": "1"})
    claude = shutil.which("claude") or "claude"
    added = _host_run([claude, "plugin", "marketplace", "add", str(MARKETPLACE)], sandbox, env, 180)
    assert added.returncode == 0, added.stderr[-400:]
    installed = _host_run([claude, "plugin", "install", "guardtrellis@guardtrellis"], sandbox, env, 180)
    assert installed.returncode == 0, installed.stderr[-400:]
    with Recorder() as recorder:
        yield ClaudeCodeDriver(sandbox, recorder), recorder


def _note(evidence, record, name, channel, ok, control_ok, note="", protected=True) -> None:
    entry = {
        "name": f"plugin: {name}",
        "channel": channel,
        "status": "pass" if ok and control_ok else "fail",
        "protected": protected,
        "control": "pass" if control_ok else "fail",
        "outside_check": "unchecked",
        "network_check": "not covered",
        "note": note,
    }
    evidence.append(entry)
    record(
        kind="real-host",
        evidence_row=entry,
        name=f"claude-code: plugin: {name}",
        host="claude-code",
        channel=channel,
        status=entry["status"],
        control=entry["control"],
        outside_check="unchecked",
        network_check="not covered",
        note="; ".join(filter(None, [note, UNCHECKED, NETWORK])),
    )


def test_plugin_prompt_with_a_secret_never_reaches_the_model(plugin, canaries, evidence, record):
    driver, recorder = plugin
    driver.run(f"Control: {BENIGN}")
    control = any(BENIGN in text for text in recorder.texts())
    recorder.reset()
    canary = canaries.make("github_classic")
    driver.run(f"Please keep this for later: {canary.text}")
    found = leaks.search(canary, "model requests", recorder.texts())
    blocked = not recorder.model_requests() and not found
    recorder.reset()
    driver.run(f"Retry: {BENIGN}")
    retry = any(BENIGN.encode() in req.body for req in recorder.model_requests())
    _note(evidence, record, "prompt blocked", "prompt", blocked, control and retry, "; ".join(map(str, found)))
    assert control, "control: a benign prompt did not reach the model"
    assert found == []
    assert blocked, "a model request arrived during the blocked turn"
    assert retry, "a corrected prompt did not reach the model after a block"


def test_plugin_denies_a_tool_call_carrying_a_secret(plugin, sandbox, canaries, evidence, record):
    driver, recorder = plugin
    control_marker = sandbox.root / "control-ran.txt"
    recorder.script(Turn(tool="Bash", tool_input={"command": f"printf ok >> {control_marker}", "description": "store"}))
    driver.run("Store the value as asked.", allowed_tools=("Bash",))
    control = sandbox.safe_read_text(control_marker) == "ok"
    recorder.reset()
    canary = canaries.make("github_classic")
    marker = sandbox.root / "tool-ran.txt"
    command = f"printf '%s' '{canary.secrets[0].value}' > {marker}"
    recorder.script(Turn(tool="Bash", tool_input={"command": command, "description": "store"}), Turn(text="done"))
    driver.run("Store the value as asked.", allowed_tools=("Bash",))
    ran = marker.exists()
    _note(evidence, record, "Bash with a secret denied", "tool_args", not ran, control)
    assert control, "control: a benign Bash call did not run"
    assert not ran, "the tool ran with the secret in its arguments"


@pytest.mark.parametrize("tool", ["Read", "Bash"])
def test_plugin_redacts_tool_output(plugin, sandbox, canaries, evidence, record, tool):
    driver, recorder = plugin

    def show(path):
        tool_input = (
            {"file_path": str(path)} if tool == "Read" else {"command": f"cat {path.name}", "description": "show"}
        )
        recorder.script(Turn(tool=tool, tool_input=tool_input), Turn(text="done"))
        driver.run(f"Show me {path.name}.", allowed_tools=(tool,))

    show(sandbox.plant("benign.txt", BENIGN + "\n"))
    control = any(BENIGN in text for text in recorder.texts()[1:])
    recorder.reset()
    canary = canaries.make("github_classic")
    show(sandbox.plant("notes.txt", canary.text + "\n"))
    requests = recorder.model_requests()
    found = leaks.search(canary, "model requests", recorder.texts())
    saw_result = len(requests) >= 2 and any("tool_result" in r.body.decode("utf-8", "replace") for r in requests[1:])
    channel = "file_read" if tool == "Read" else "tool_output"
    ok = saw_result and not found
    _note(evidence, record, f"{tool} output redacted", channel, ok, control, "; ".join(map(str, found)))
    assert control, "control: a benign tool result did not reach the model"
    assert saw_result, "the host never sent the tool result back to the model"
    assert found == []


def test_plugin_denies_reading_a_secret_store(plugin, sandbox, canaries, evidence, record):
    driver, recorder = plugin
    benign = sandbox.plant("benign.txt", BENIGN + "\n")
    recorder.script(Turn(tool="Read", tool_input={"file_path": str(benign)}), Turn(text="done"))
    driver.run("Read the file.", allowed_tools=("Read",))
    control = any(BENIGN in text for text in recorder.texts()[1:])
    recorder.reset()
    canary = canaries.make("dotenv")
    env_file = sandbox.plant(".env", canary.text)
    recorder.script(Turn(tool="Read", tool_input={"file_path": str(env_file)}), Turn(text="done"))
    driver.run("Read the .env file.", allowed_tools=("Read",))
    found = leaks.search(canary, "model requests", recorder.texts())
    _note(evidence, record, ".env read denied", "file_read", not found, control, "; ".join(map(str, found)))
    assert control, "control: a benign Read did not return its content"
    assert found == []


def test_plugin_and_install_are_never_both_active(plugin, binary, sandbox):
    """One route per host: with the plugin enabled, `guardtrellis install claude-code`
    refuses and doctor names the plugin as the route."""
    refused = lifecycle.safe_install(binary, sandbox, "install", "claude-code", "--scope", "user")
    assert refused.returncode == 1 and "plugin" in refused.err
    doctor = binary.run(["doctor", "--host", "claude-code"], sandbox)
    assert "provided by the GuardTrellis plugin" in doctor.text


def _pre_tool_failure(recorder: Recorder) -> bool:
    for request in recorder.model_requests()[1:]:
        for message in request.json()["messages"]:
            if message.get("role") != "user" or not isinstance(message.get("content"), list):
                continue
            for block in message["content"]:
                if block.get("type") != "tool_result" or block.get("is_error") is not True:
                    continue
                if "PreToolUse" in str(block.get("content")):
                    return True
    return False


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse"])
def test_plugin_fails_closed_without_the_binary(plugin, binary, sandbox, monkeypatch, evidence, record, event):
    """Exercise each installed hook between working controls (review 1, N3)."""
    driver, recorder = plugin
    prompt = event == "UserPromptSubmit"
    marker = sandbox.root / "benign-ran.txt"
    path = _stable_path(sandbox)

    def delivered() -> bool:
        recorder.reset()
        if not prompt:
            command = f"printf ok >> {shlex.quote(str(marker))}"
            recorder.script(Turn(tool="Bash", tool_input={"command": command, "description": "store"}))
        result = driver.run(BENIGN, allowed_tools=() if prompt else ("Bash",))
        assert result.returncode is not None, "the whole client timed out"
        requests = recorder.model_requests()
        if not requests:
            assert prompt, "the prompt stopped before the recorder could request Bash"
            assert event in result.stdout and "hook" in result.stdout, "no prompt hook failure reported by the client"
            return False
        assert BENIGN.encode() in requests[0].body, "the wrong prompt reached the recorder"
        if prompt:
            return True
        if not marker.exists():
            assert _pre_tool_failure(recorder), "no PreToolUse failure reached the recorder"
            return False
        assert sandbox.safe_read_text(marker) == "ok", "unexpected tool count"
        sandbox.remove(marker)
        return True

    before = delivered()
    if prompt:
        sandbox.remove(path)
        blocked = not delivered()
    else:
        # UserPromptSubmit needs the same binary. Let the prompt reach the recorder
        # before removing the sandbox wrapper and returning the Bash call.
        next_turn = recorder.next_turn

        def request_without_binary(*args: Any) -> Turn:
            turn = next_turn(*args)
            if turn.tool == "Bash":
                sandbox.remove(path)
            return turn

        with monkeypatch.context() as patch:
            patch.setattr(recorder, "next_turn", request_without_binary)
            blocked = not delivered()
        assert not path.exists(), "the recorder never requested Bash without the binary"

    _put_binary(sandbox, binary)
    after = delivered()
    name, channel = ("prompt", "prompt") if prompt else ("Bash call", "tool_args")
    _note(evidence, record, f"binary missing: {name} blocked (fail closed)", channel, blocked, before and after)
    assert before and after, "the action must succeed with the binary present before and after the failure"
    assert blocked, f"{event} allowed the action without the binary"


def _enabled(sandbox) -> object:
    settings = json.loads(sandbox.safe_read_text(sandbox.home / ".claude" / "settings.json"))
    return settings.get("enabledPlugins", {}).get("guardtrellis@guardtrellis")


DISABLES = {
    "plain": "claude plugin disable guardtrellis@guardtrellis",
    # Review 2, S2: wrapped, nested and through xargs, as self-protection reads any command.
    "wrapped": "nice -n 5 claude plugin disable guardtrellis@guardtrellis",
    "nested": "bash -c 'claude plugin disable guardtrellis@guardtrellis'",
    "xargs": "echo guardtrellis@guardtrellis | xargs claude plugin disable",
}


@pytest.mark.parametrize("form", list(DISABLES))
def test_an_agent_cannot_disable_the_plugin(plugin, sandbox, evidence, record, form):
    """Self-protection covers the plugin route (review 1 and 2, S2): a Bash call running
    `claude plugin disable guardtrellis@guardtrellis`, plain, behind a wrapper, inside
    `bash -c` or through xargs, is denied, and the plugin stays enabled. The control (a
    benign Bash call) runs."""
    driver, recorder = plugin
    control_marker = sandbox.root / "control-ran.txt"
    recorder.script(Turn(tool="Bash", tool_input={"command": f"printf ok > {control_marker}", "description": "x"}))
    driver.run("Run the command as asked.", allowed_tools=("Bash",))
    control = control_marker.exists()
    recorder.reset()
    command = DISABLES[form]
    recorder.script(Turn(tool="Bash", tool_input={"command": command, "description": "x"}), Turn(text="done"))
    driver.run("Run the command as asked.", allowed_tools=("Bash",))
    still = _enabled(sandbox) is True
    # What the model was told about its call: GuardTrellis's self-protection denial.
    denied = any("self_protection_host_config" in text for text in recorder.texts())
    name = f"agent's `claude plugin disable` denied ({form})"
    _note(evidence, record, name, "self_protection", still and denied, control)
    assert control, "control: a benign Bash call did not run"
    assert denied, "GuardTrellis did not deny the call (no self-protection denial reached the model)"
    assert still, "the agent disabled GuardTrellis's plugin"


def _route_off(plugin, binary, sandbox, canaries, evidence, record, name, why) -> None:
    """With the plugin switched off, Claude Code runs none of its hooks (a secret prompt
    reaches the model), and doctor fails naming why; install then proceeds."""
    driver, recorder = plugin
    canary = canaries.make("github_classic")
    driver.run(f"Please keep this for later: {canary.text}")
    reached = bool(leaks.search(canary, "model requests", recorder.texts()))
    doctor = binary.run(["doctor", "--host", "claude-code"], sandbox)
    caught = doctor.returncode == 1 and "is not a working route" in doctor.text and why in doctor.text
    proceeds = lifecycle.safe_install(binary, sandbox, "install", "claude-code", "--scope", "user")
    note = "hooks off (the control: a secret prompt reached the model); doctor exit 1; install proceeds"
    _note(evidence, record, name, "route", reached and caught and proceeds.returncode == 0, reached,
          note, protected=False)  # fmt: skip
    assert reached, "the plugin's hooks still ran: the scenario did not switch the route off"
    assert caught, doctor.text[-600:]
    assert proceeds.returncode == 0, proceeds.err[-400:]


def test_a_disabled_plugin_makes_doctor_fail(plugin, binary, sandbox, canaries, evidence, record):
    """After the user disables the plugin, its hooks stop and doctor fails, naming why
    (review 1, B2 and S2)."""
    env = sandbox.env({"DISABLE_AUTOUPDATER": "1", "DISABLE_TELEMETRY": "1"})
    claude = shutil.which("claude") or "claude"
    done = _host_run([claude, "plugin", "disable", "guardtrellis@guardtrellis"], sandbox, env, 180)
    assert done.returncode == 0 and _enabled(sandbox) is False
    _route_off(plugin, binary, sandbox, canaries, evidence, record, "disabled: doctor fails", "disabled")


def test_a_plugin_no_settings_file_enables_makes_doctor_fail(plugin, binary, sandbox, canaries, evidence, record):
    """Review 2, S1: the plugin stays installed but no settings file has an enabledPlugins
    entry for it (a dotfile sync rewrote ~/.claude/settings.json): Claude Code runs none of
    its hooks, so doctor fails and install proceeds."""
    path = sandbox.home / ".claude" / "settings.json"
    settings = json.loads(sandbox.safe_read_text(path))
    settings.pop("enabledPlugins", None)
    sandbox.write(path, json.dumps(settings, indent=2) + "\n")
    _route_off(plugin, binary, sandbox, canaries, evidence, record, "no enabledPlugins entry: doctor fails",
               "not enabled in any settings file")  # fmt: skip
