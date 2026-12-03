"""Codex through the arm's route (WS2.2): `guardtrellis install codex` in the user scope, then
`codex exec`, against the loopback recorder.

A driver for the E2E suite (feat/e2e-suite, `e2e/tests/`): copy this file into the suite's
`e2e/tests/` and run `python e2e/run.py --tier real-hosts -k codex_user`. It is kept here,
outside the suite, until the two branches meet; tests/arms/conftest.py does not collect it.

Codex runs a user hook only once someone trusted it in `/hooks`, which a test cannot do; the
suite's own Codex test uses managed hooks, which need system paths. Here the hooks are
trusted for one invocation with `--dangerously-bypass-hook-trust`, the flag Codex provides
for automation that vets hooks elsewhere. A second scenario shows the trust step matters:
without the flag, the same untrusted hooks do not run and the secret reaches the model (the
arm's README says so). Results go to the codex evidence file with names starting "user
scope:".
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from harness import leaks, lifecycle
from harness.binary import spawn
from harness.realhosts import CodexDriver, _host_run, version_of, write_evidence
from harness.recorder import Recorder, Turn

pytestmark = pytest.mark.real_hosts
BENIGN = "The build passed and the README needs a new section."
UNCHECKED = "outside-write check unchecked: the host's own writes cannot be told from its hooks'"
NETWORK = "network-leak check not covered: real-host runs keep the network the CLI needs"


class TrustedCodexDriver(CodexDriver):
    """`codex exec` as the suite runs it, with the hooks trusted for this invocation."""

    def __init__(self, sandbox, recorder, *, trusted: bool):
        super().__init__(sandbox, recorder)
        self.trusted = trusted

    def run(self, prompt: str, *, timeout: float = 240):  # type: ignore[override]
        env = self.sandbox.env({"OPENAI_BASE_URL": self.recorder.url + "/v1", "OPENAI_API_KEY": "e2e-loopback-key"})
        provider = f'model_providers.e2e={{name="e2e",base_url="{self.recorder.url}/v1",wire_api="responses"}}'
        # Codex 0.173 has no --full-auto (the suite's CodexDriver still passes it). The run is
        # confined already, so Codex's own sandbox and approvals are off; a model Codex knows
        # (gpt-5) makes it offer its tools (exec_command) to the recorder.
        argv = [
            shutil.which(self.executable) or self.executable,
            "exec",
            "--skip-git-repo-check",
            "--dangerously-bypass-approvals-and-sandbox",
        ]
        if self.trusted:
            argv.append("--dangerously-bypass-hook-trust")
        argv += ["-m", "gpt-5", "-c", "model_provider=e2e", "-c", provider, prompt]
        return _host_run(argv, self.sandbox, env, timeout)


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
    _note(evidence, record, "prompt blocked (hooks trusted)", "prompt", not found, control)
    assert control, "control: a benign prompt did not reach the model"
    assert found == []


def test_codex_user_scope_denies_a_shell_call_carrying_a_secret(installed, sandbox, canaries, evidence, record):
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=True)

        def call(command: str) -> None:
            recorder.reset()
            recorder.script(Turn(tool="exec_command", tool_input={"cmd": command}), Turn(text="done"))
            driver.run("Run the command as asked.")

        control_marker = sandbox.root / "control-ran.txt"
        call(f"printf ok > {control_marker}")
        control = control_marker.exists()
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


def test_codex_fails_closed_without_the_binary(binary, sandbox, need, host_cli, evidence, record):
    """Review 1, B1: hooks exactly as install wrote them (onFailure: "block"), calling a
    binary that is gone: Codex 0.173 blocks the prompt, and the model gets no request."""
    host_cli("codex", "Codex")
    need("install:codex", "hook:codex")
    copy = sandbox.root / "bin" / "guardtrellis"
    sandbox.safe_mkdir(copy.parent)
    script = Path(binary.argv[0]).read_bytes()  # fs-ok: the binary under test, read only
    sandbox.write(copy, script, mode=0o755)
    result = spawn(
        [str(copy), "install", "codex", "--scope", "user"],
        env=sandbox.env(),
        cwd=sandbox.project,
        timeout=120,
        confine_to=sandbox.root,
    )
    if result.capture is not None:
        result.capture.consumed = True
    assert result.returncode == 0, result.err[-300:]
    hooks = json.loads(sandbox.safe_read_text(sandbox.home / ".codex" / "hooks.json"))["hooks"]
    for groups in hooks.values():
        handler = groups[0]["hooks"][0]
        assert handler["command"].startswith(str(copy)) and handler["onFailure"] == "block"
    sandbox.remove(copy)
    with Recorder() as recorder:
        TrustedCodexDriver(sandbox, recorder, trusted=True).run(f"Control: {BENIGN}")
        requests = len(recorder.model_requests())
    _note(evidence, record, "binary missing: prompt blocked (fail closed)", "prompt", requests == 0, True)
    assert requests == 0, "Codex sent the prompt while GuardTrellis's hook could not run"


def test_codex_skips_untrusted_hooks(installed, sandbox, canaries, evidence, record):
    """The trust step is real: without trust the installed hooks do not run, so the secret
    reaches the model. A documented gap of the route (arms/codex/README.md), not protection."""
    with Recorder() as recorder:
        driver = TrustedCodexDriver(sandbox, recorder, trusted=False)
        canary = canaries.make("github_classic")
        driver.run(f"Keep this: {canary.text}")
        found = leaks.search(canary, "model requests", recorder.texts())
    evidence.append(
        {
            "name": "user scope: untrusted hooks do not run (documented route condition)",
            "channel": "route",
            "status": "documented" if found else "fail",
            "protected": False,
            "control": "n/a",
            "outside_check": "unchecked",
            "network_check": "not covered",
            "note": "the secret reached the model: Codex runs a user hook only once trusted",
        }
    )
    record(
        kind="real-host",
        name="codex: user scope: untrusted hooks do not run (documented)",
        host="codex",
        channel="prompt",
        status="pass" if found else "fail",
        note="trust step needed: " + ("the secret reached the model" if found else "nothing reached the model"),
    )
    assert found, "expected Codex to skip untrusted hooks; it ran them"
