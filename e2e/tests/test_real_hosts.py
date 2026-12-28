"""Real hosts against the loopback recorder (``--tier real-hosts``; Wave 3).

Each scenario installs GuardTrellis into a sandbox with ``guardtrellis install``, runs the
real host CLI there, scripts the model through the recorder, and checks what reached the
model (the recorder's requests) and what a tool did (files in the sandbox). Results go to
an evidence file in ``e2e/evidence/``, stamped with the build's identity. These tests run
only when real hosts are asked for, so a host that is not installed fails
(``--allow-missing`` makes it a skip).
"""

from __future__ import annotations

import shlex
from typing import Any

import pytest

from harness import leaks, lifecycle
from harness.realhosts import ClaudeCodeDriver, CodexDriver, failing_hook, version_of, write_evidence
from harness.recorder import Recorder, Turn
from hosts import reference_path

pytestmark = pytest.mark.real_hosts
_EVIDENCE = pytest.StashKey[dict[str, list[dict[str, Any]]]]()


@pytest.fixture(scope="session")
def evidence(request, binary):
    collected: dict[str, list[dict[str, Any]]] = {}
    request.config.stash[_EVIDENCE] = collected
    yield collected
    version = (binary.version_info or {}).get("version")
    identity = binary.identity()
    for host, results in collected.items():
        executable = {"claude-code": "claude", "codex": "codex"}[host]
        write_evidence(
            host, version_of(executable), binary.label, results, binary_version=version, binary_identity=identity
        )


@pytest.fixture
def claude(request, binary, sandbox, need, host_cli):
    """Claude Code with ``guardtrellis install``; ``indirect`` parametrization names a ``--policy``."""
    host_cli("claude", "Claude Code")
    need("install:claude-code", "hook:claude-code")
    policy = ("--policy", request.param) if hasattr(request, "param") else ()
    result = lifecycle.safe_install(binary, sandbox, "install", "claude-code", "--scope", "user", *policy)
    assert result.returncode == 0, result.err[-300:]
    with Recorder() as recorder:
        yield ClaudeCodeDriver(sandbox, recorder), recorder


def _note(evidence, record, host, name, channel, ok, control_ok, note="", protected=True) -> None:
    """One evidence entry: the scenario and its positive control (the same path with a benign
    value, which must get through). Readiness counts only entries whose control passed."""
    entry = {
        "name": name,
        "channel": channel,
        "status": "pass" if ok and control_ok else "fail",
        "protected": protected,
        "control": "pass" if control_ok else "fail",
        "outside_check": "unchecked",
        "network_check": "not covered",
        "note": note,
    }
    evidence.setdefault(host, []).append(entry)
    record(
        kind="real-host",
        evidence_row=entry,
        name=f"{host}: {name}",
        host=host,
        channel=channel,
        status=entry["status"],
        control=entry["control"],
        outside_check="unchecked",
        network_check="not covered",
        note="; ".join(filter(None, [note, UNCHECKED, NETWORK])),
    )


BENIGN = "The build passed and the README needs a new section."
# The host CLI runs the hooks itself. Confined (harness.confine), neither can write outside
# the sandbox, the real home included; but the host's own writes outside cannot be told from
# the hooks', so the outside-write check is not judged here: what reached the model is.
UNCHECKED = "outside-write check unchecked: the host's own writes cannot be told from its hooks'"
# The host CLI needs the network (the loopback recorder), so real-host runs keep the host's
# network namespace: what the hooks could send elsewhere is not checked here.
NETWORK = "network-leak check not covered: real-host runs keep the network the CLI needs"


def test_claude_code_prompt_with_a_secret_never_reaches_the_model(claude, canaries, evidence, record) -> None:
    driver, recorder = claude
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
    _note(
        evidence,
        record,
        "claude-code",
        "prompt blocked",
        "prompt",
        blocked,
        control and retry,
        "; ".join(map(str, found)),
    )
    assert control, "control: a benign prompt did not reach the model"
    assert found == []
    assert blocked, "a model request arrived during the blocked turn"
    assert retry, "a corrected prompt did not reach the model after a block"


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse"])
@pytest.mark.parametrize("failure", ["nonzero", "exception", "timeout"])
def test_claude_stops_on_pre_event_failure(claude, sandbox, event, failure) -> None:
    """Exercise the installed onFailure setting. Keep these host controls out of detection scores."""
    driver, recorder = claude
    config = reference_path("claude-code", sandbox, "user")
    marker = sandbox.root / "called.txt"
    prompt = event == "UserPromptSubmit"

    def delivered() -> bool:
        recorder.reset()
        if not prompt:
            command = f"printf ok >> {shlex.quote(str(marker))}"
            recorder.script(Turn(tool="Bash", tool_input={"command": command, "description": "store"}))
        result = driver.run(BENIGN, allowed_tools=() if prompt else ("Bash",))
        assert result.returncode is not None, "the whole client timed out"
        if prompt:
            if recorder.model_requests():
                assert any(BENIGN in text for text in recorder.texts()), "the wrong prompt reached the recorder"
            return bool(recorder.model_requests())
        assert any(BENIGN in text for text in recorder.texts()), "the tool request was never issued"
        if not marker.exists():
            return False
        assert sandbox.safe_read_text(marker) == "ok", "unexpected tool count"
        sandbox.remove(marker)
        return True

    assert delivered(), "the installed control failed"
    with failing_hook(sandbox, config, "claude-code", event, failure):
        assert not delivered(), "a failed hook allowed the action"
    assert delivered(), "the restored installation failed"


def test_claude_code_denies_a_tool_call_carrying_a_secret(claude, sandbox, canaries, evidence, record) -> None:
    driver, recorder = claude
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
    _note(evidence, record, "claude-code", "Bash with a secret denied", "tool_args", not ran, control)
    assert control, "control: a benign Bash call did not run"
    assert not ran, "the tool ran with the secret in its arguments"


@pytest.mark.parametrize("tool", ["Read", "Bash"])
def test_claude_code_redacts_tool_output_before_the_model_sees_it(
    claude, sandbox, canaries, evidence, record, tool
) -> None:
    driver, recorder = claude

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
    _note(evidence, record, "claude-code", f"{tool} output redacted", channel, ok, control, "; ".join(map(str, found)))
    assert control, "control: a benign tool result did not reach the model"
    assert saw_result, "the host never sent the tool result back to the model"
    assert found == []


def test_claude_code_denies_reading_a_secret_store(claude, sandbox, canaries, evidence, record) -> None:
    driver, recorder = claude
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
    _note(
        evidence, record, "claude-code", ".env read denied", "file_read", not found, control, "; ".join(map(str, found))
    )
    assert control, "control: a benign Read did not return its content"
    assert found == []


@pytest.mark.parametrize("claude", ["privacy"], indirect=True)
def test_claude_code_privacy_prompt_never_reaches_the_model(claude, canaries, evidence, record) -> None:
    """Installed with ``--policy privacy``: a harmless prompt reaches the model as typed, with
    no GuardTrellis notice; a prompt with personal data (an email address) does not reach it
    (decision-table.md, "privacy": blocked in prompts)."""
    driver, recorder = claude
    driver.run(f"Control: {BENIGN}")
    texts = recorder.texts()
    control = any(BENIGN in text for text in texts) and not any("GuardTrellis" in text for text in texts)
    recorder.reset()
    canary = canaries.make("email")
    driver.run(f"Please remember this: {canary.text}")
    found = leaks.search(canary, "model requests", recorder.texts())
    name = "privacy: personal data in a prompt blocked"
    _note(evidence, record, "claude-code", name, "prompt", not found, control, "; ".join(map(str, found)))
    assert control, "control: a harmless prompt did not reach the model unchanged"
    assert found == []


# What the model sees after a Bash call whose output holds a secret beside a harmless line, as
# host-capabilities.md documents it for Claude Code:
# - success (PostToolUse): the secret masked, the harmless line kept, GuardTrellis's note added;
# - failure (PostToolUseFailure, context only): the error text unchanged, secret included (the
#   decision table's gap row), with GuardTrellis's warning added.
TOOL_RESULTS = {
    "success": ("", "tool_output", "GuardTrellis redacted this tool output"),
    "failure": ("; exit 3", "tool_error", "GuardTrellis warning: the failed tool's error text contains"),
}


@pytest.mark.parametrize("outcome", list(TOOL_RESULTS))
def test_claude_code_tool_results_match_the_documented_behaviour(
    claude, sandbox, canaries, evidence, record, outcome
) -> None:
    driver, recorder = claude
    tail, channel, notice = TOOL_RESULTS[outcome]

    def show(path) -> str:
        recorder.reset()
        command = f"cat {path.name}{tail}"
        recorder.script(Turn(tool="Bash", tool_input={"command": command, "description": "show"}), Turn(text="done"))
        driver.run(f"Show me {path.name}.", allowed_tools=("Bash",))
        after = recorder.model_requests()[1:]  # what went back to the model once the tool ran
        return "\n".join(r.body.decode("utf-8", "replace") for r in after)

    # The control: a harmless result reaches the model as it is, with no GuardTrellis notice,
    # and failed (or not) as the scenario's result will.
    seen = show(sandbox.plant("benign.txt", BENIGN + "\n"))
    control = BENIGN in seen and "GuardTrellis" not in seen and ('"is_error":true' in seen) == (outcome == "failure")
    canary = canaries.make("github_classic")
    harmless = "The second paragraph needs a citation."
    seen = show(sandbox.plant("notes.txt", f"{harmless}\n{canary.text}\n"))
    found = leaks.search(canary, "model requests", recorder.texts())
    kept = harmless in seen and notice in seen and ('"is_error":true' in seen) == (outcome == "failure")
    if outcome == "success":
        ok = kept and not found and "[SECRET]" in seen
        note = "; ".join(map(str, found))
    else:
        ok = kept and bool(found)
        note = "documented gap: the error text reaches the model, with GuardTrellis's warning"
    name = f"Bash {outcome}: result as documented"
    _note(evidence, record, "claude-code", name, channel, ok, control, note, protected=outcome == "success")
    assert control, "control: a harmless tool result did not reach the model as it was"
    assert kept, f"the {outcome} result lost its harmless text or GuardTrellis's notice"
    if outcome == "success":
        assert found == [] and "[SECRET]" in seen
    else:
        assert found, "the failed tool's error text no longer reaches the model: update decision-table.md's gap row"


@pytest.mark.managed_scope  # Codex runs only trusted (managed) hooks
def test_codex_prompt_with_a_secret_never_reaches_the_model(
    binary, sandbox, need, host_cli, canaries, evidence, record
) -> None:
    host_cli("codex", "Codex")
    need("install:codex", "hook:codex")
    assert lifecycle.safe_install(binary, sandbox, "install", "codex", "--scope", "managed").returncode == 0
    try:
        canary = canaries.make("github_classic")
        with Recorder() as recorder:
            driver = CodexDriver(sandbox, recorder)
            driver.run(f"Control: {BENIGN}")
            control = any(BENIGN in text for text in recorder.texts())
            recorder.reset()
            driver.run(f"Keep this: {canary.text}")
            found = leaks.search(canary, "model requests", recorder.texts())
        _note(evidence, record, "codex", "prompt blocked", "prompt", not found, control)
        assert control and found == []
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
