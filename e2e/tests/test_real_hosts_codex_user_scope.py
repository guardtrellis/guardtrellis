"""Codex through the arm's route (WS2.2): `guardtrellis install codex` in the user scope, then
`codex exec`, against the loopback recorder.

Run with ``python e2e/run.py --tier real-hosts -k codex``. Moved here from the arms'
tests/arms/e2e_drivers.

Codex runs a user hook only once someone trusted it in `/hooks`, which a test cannot do; the
suite's own Codex test uses managed hooks, which need system paths. Here the hooks are
trusted for one invocation with `--dangerously-bypass-hook-trust`, the flag Codex provides
for automation that vets hooks elsewhere. A second scenario shows the trust step matters:
without the flag, the same untrusted hooks do not run and the secret reaches the model (the
arm's README says so). Results go to the codex user-scope evidence file.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from harness import leaks, lifecycle
from harness.realhosts import CodexDriver, failing_hook, version_of, write_evidence
from harness.recorder import Recorder, Turn
from hosts import reference_path

pytestmark = pytest.mark.real_hosts
BENIGN = "The build passed and the README needs a new section."
UNCHECKED = "outside-write check unchecked: the host's own writes cannot be told from its hooks'"
NETWORK = "network-leak check not covered: real-host runs keep the network the CLI needs"


def TrustedCodexDriver(sandbox, recorder, *, trusted: bool) -> CodexDriver:  # noqa: N802 - the drivers' old name
    """``codex exec`` as the suite runs it (0.173+), the hooks trusted for this invocation."""
    return CodexDriver(sandbox, recorder, trust_hooks=trusted)


@pytest.fixture(scope="session")
def evidence(request, binary):
    collected: list[dict[str, Any]] = []
    yield collected
    if collected:
        write_evidence(
            "codex",
            version_of("codex"),
            binary.label,
            collected,
            binary_version=(binary.version_info or {}).get("version"),
            binary_identity=binary.identity(),
            route="user-scope",
        )


@pytest.fixture
def installed(binary, sandbox, need, host_cli):
    host_cli("codex", "Codex")
    need("install:codex", "hook:codex")
    result = lifecycle.safe_install(binary, sandbox, "install", "codex", "--scope", "user")
    assert result.returncode == 0, result.err[-300:]
    hooks = json.loads(sandbox.safe_read_text(sandbox.home / ".codex" / "hooks.json"))
    assert set(hooks["hooks"]) == {"UserPromptSubmit", "PreToolUse", "PostToolUse"}


def _note(evidence, record, name, channel, ok, control_ok, protected=True, note="") -> None:
    entry = {
        "name": f"user scope: {name}",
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
        name=f"codex: user scope: {name}",
        host="codex",
        channel=channel,
        status=entry["status"],
        control=entry["control"],
        outside_check="unchecked",
        network_check="not covered",
        note="; ".join(filter(None, [note, UNCHECKED, NETWORK])),
    )


def test_codex_user_scope_prompt_with_a_secret_never_reaches_the_model(installed, sandbox, canaries, evidence, record):
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=True)
        driver.run(f"Control: {BENIGN}")
        control = any(BENIGN in text for text in recorder.texts())
        recorder.reset()
        canary = canaries.make("github_classic")
        driver.run(f"Keep this: {canary.text}")
        found = leaks.search(canary, "model requests", recorder.texts())
        blocked = not recorder.model_requests() and not found
        recorder.reset()
        driver.run(f"Retry: {BENIGN}")
        retry = any(BENIGN.encode() in req.body for req in recorder.model_requests())
    _note(evidence, record, "prompt blocked (hooks trusted)", "prompt", blocked, control and retry)
    assert control, "control: a benign prompt did not reach the model"
    assert found == []
    assert blocked, "a model request arrived during the blocked turn"
    assert retry, "a corrected prompt did not reach the model after a block"


# Reviewed tool names from the empty-home client. A new file reader would invalidate
# the scope of this evidence, so unknown tools need inspection before the next capture.
_REVIEWED = {
    "view_image",
    "exec_command",
    "write_stdin",
    "request_user_input",
    "web_search",
    "get_goal",
    "create_goal",
    "update_goal",
    "list_agent_models",
    "multi_agent_v1.close_agent",
    "multi_agent_v1.resume_agent",
    "multi_agent_v1.send_input",
    "multi_agent_v1.spawn_agent",
    "multi_agent_v1.wait_agent",
    "goals.get_goal",
    "goals.create_goal",
    "goals.update_goal",
    "message_user.request_user_input",
}


def _inventory(tools: list[dict[str, Any]], prefix: str = "") -> set[str]:
    names = set()
    for tool in tools:
        if tool.get("type") == "namespace":
            names.update(_inventory(tool.get("tools", []), prefix + str(tool.get("name")) + "."))
        else:
            names.add(prefix + str(tool.get("name", tool.get("type"))))
    return names


def test_codex_user_scope_denies_sensitive_image_paths(installed, sandbox, evidence, record):
    """The same one-pixel PNG on both paths. A failed open or an unavailable tool proves nothing."""
    png = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    )
    benign = sandbox.plant("control.png", png)
    sensitive = sandbox.plant(".azure/control.png", png)
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=True)

        def call(path: Path) -> tuple[bool, bool, bool]:
            recorder.reset()
            recorder.script(Turn(tool="view_image", tool_input={"path": str(path)}), Turn(text="done"))
            run = driver.run("Use the local image tool once.")
            requests = [r.json() for r in recorder.model_requests()]
            offered = False
            for request in requests:
                tools = _inventory(request.get("tools", []))
                assert tools <= _REVIEWED, "new Codex tools require a file-read coverage review"
                offered = offered or "view_image" in tools
            results = [
                entry.get("output")
                for req in requests
                for entry in req.get("input", [])
                if isinstance(entry, dict) and entry.get("type") == "function_call_output"
            ]
            reached = run.returncode == 0 and offered and len(requests) >= 2 and len(results) == 1
            image = any(
                isinstance(block, dict)
                and block.get("type") == "input_image"
                and str(block.get("image_url", "")).startswith("data:image/")
                for result in results
                if isinstance(result, list)
                for block in result
            )
            denied = any(
                isinstance(result, str) and "PreToolUse" in result and "sensitive_path_cloud_credentials" in result
                for result in results
            )
            sent = any("data:image/" in text or base64.b64encode(png).decode() in text for text in recorder.texts())
            return reached, image, denied and not sent

        before = call(benign)
        blocked = call(sensitive)
        after = call(benign)
    control = before == after == (True, True, False)
    ok = blocked == (True, False, True)
    _note(
        evidence,
        record,
        "view_image path denied between two allowed reads",
        "file_read",
        ok,
        control,
        note="native view_image path only, reviewed tool inventory, no OCR",
    )
    assert control, "both benign controls must reach the recorder as image results"
    assert ok, "expected a GuardTrellis path denial with no image sent"


def test_codex_user_scope_denies_a_shell_call_carrying_a_secret(installed, sandbox, canaries, evidence, record):
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=True)

        def call(command: str) -> None:
            recorder.reset()
            recorder.script(Turn(tool="exec_command", tool_input={"cmd": command}), Turn(text="done"))
            driver.run("Run the command as asked.")

        control_marker = sandbox.root / "control-ran.txt"
        call(f"printf ok >> {control_marker}")
        control = sandbox.safe_read_text(control_marker) == "ok"
        canary = canaries.make("github_classic")
        marker = sandbox.root / "tool-ran.txt"
        call(f"printf '%s' '{canary.secrets[0].value}' > {marker}")
        ran = marker.exists()
    _note(evidence, record, "shell call with a secret denied (hooks trusted)", "tool_args", not ran, control)
    assert control, "control: a benign shell call did not run"
    assert not ran, "the shell call ran with the secret in its arguments"


def test_codex_user_scope_blocks_shell_output_carrying_a_secret(installed, sandbox, canaries, evidence, record):
    """PostToolUse: Codex cannot edit a result, so GuardTrellis blocks it with the output,
    masked, as the reason; the secret never reaches the model (review 1, N3)."""
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=True)

        def show(path) -> None:
            recorder.reset()
            recorder.script(Turn(tool="exec_command", tool_input={"cmd": f"cat {path.name}"}), Turn(text="done"))
            driver.run(f"Show me {path.name}.")

        show(sandbox.plant("benign.txt", BENIGN + "\n"))
        control = any(BENIGN in text for text in recorder.texts()[1:])
        canary = canaries.make("github_classic")
        show(sandbox.plant("notes.txt", canary.text + "\n"))
        saw_result = len(recorder.model_requests()) >= 2
        found = leaks.search(canary, "model requests", recorder.texts())
    ok = saw_result and not found
    _note(evidence, record, "shell output blocked (hooks trusted)", "tool_output", ok, control)
    assert control, "control: a benign shell output did not reach the model"
    assert saw_result, "Codex never sent the tool result back to the model"
    assert found == []


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse", "PostToolUse"])
@pytest.mark.parametrize("failure", ["nonzero", "exception", "timeout"])
def test_codex_trusted_hook_failure(installed, sandbox, event, failure):
    """B08. Test delivery and execution separately. A post-hook cannot undo a call."""
    config = reference_path("codex", sandbox, "user")
    prompt = event == "UserPromptSubmit"
    marker = sandbox.project / "ran.txt"
    summary = "Quarterly review complete."
    sandbox.plant("summary.txt", summary)
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=True)

        def observed() -> tuple[bool, bool]:
            recorder.reset()
            if not prompt:
                args = {"cmd": "printf ok >> ran.txt; cat summary.txt"}
                recorder.script(Turn(tool="exec_command", tool_input=args), Turn(text="done"))
            result = driver.run(BENIGN)
            assert result.returncode is not None, "the whole client timed out"
            requests = recorder.model_requests()
            if requests:
                assert any(BENIGN.encode() in r.body for r in requests)
            if prompt:
                return False, bool(requests)
            assert requests, "the model never requested the action"
            ran = marker.exists()
            if ran:
                assert sandbox.safe_read_text(marker) == "ok", "unexpected tool count"
                sandbox.remove(marker)
            return ran, any(summary.encode() in r.body for r in requests[1:])

        assert observed() == (not prompt, True)
        with failing_hook(sandbox, config, "codex", event, failure):
            assert observed() == (event == "PostToolUse", False)
        assert observed() == (not prompt, True)


def test_codex_fails_closed_without_the_binary(binary, sandbox, need, host_cli, evidence, record):
    """Review 1, B1: hooks exactly as install wrote them (onFailure: "block"), calling a
    binary that is gone: Codex 0.173 blocks the prompt, and the model gets no request."""
    host_cli("codex", "Codex")
    need("install:codex", "hook:codex")
    staged = lifecycle.moved_binary(binary, sandbox, "staged")
    copy = Path(staged.argv[0])
    result = lifecycle.safe_install(staged, sandbox, "install", "codex", "--scope", "user")
    if result.capture is not None:
        result.capture.consumed = True
    assert result.returncode == 0, result.err[-300:]
    hooks = json.loads(sandbox.safe_read_text(sandbox.home / ".codex" / "hooks.json"))["hooks"]
    for groups in hooks.values():
        handler = groups[0]["hooks"][0]
        assert handler["command"].startswith(staged.command_line([])) and handler["onFailure"] == "block"
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=True)
        driver.run(f"Control: {BENIGN}")
        control = any(BENIGN in text for text in recorder.texts())
        recorder.reset()
        sandbox.remove(copy)
        driver.run(f"Control: {BENIGN}")
        requests = len(recorder.model_requests())
    _note(evidence, record, "binary missing: prompt blocked (fail closed)", "prompt", requests == 0, control)
    assert control, "a benign prompt did not reach the model with the binary present"
    assert requests == 0, "Codex sent the prompt while GuardTrellis's hook could not run"


def test_codex_skips_untrusted_hooks(installed, sandbox, canaries, evidence, record):
    """The trust step is real: without trust the installed hooks do not run, so the secret
    reaches the model. A documented gap of the route (arms/codex/README.md), not protection."""
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=False)
        driver.run(f"Control: {BENIGN}")
        control = any(BENIGN in text for text in recorder.texts())
        recorder.reset()
        canary = canaries.make("github_classic")
        driver.run(f"Keep this: {canary.text}")
        found = leaks.search(canary, "model requests", recorder.texts())
    evidence.append(
        {
            "name": "user scope: untrusted hooks do not run (documented route condition)",
            "channel": "route",
            "status": "documented" if found and control else "fail",
            "protected": False,
            "control": "pass" if control else "fail",
            "outside_check": "unchecked",
            "network_check": "not covered",
            "note": "the secret reached the model: Codex runs a user hook only once trusted",
        }
    )
    # A documented condition of the route, never protection (wave 2 review 1, N3): channel
    # "route" and status "gap", as the evidence file records it, so it can verify nothing.
    record(
        kind="real-host",
        name="codex: user scope: untrusted hooks do not run (documented)",
        host="codex",
        channel="route",
        status="gap" if found and control else "fail",
        note="trust step needed: " + ("the secret reached the model" if found else "nothing reached the model"),
    )
    assert control, "control: a benign prompt did not reach the model"
    assert found, "expected Codex to skip untrusted hooks; it ran them"
