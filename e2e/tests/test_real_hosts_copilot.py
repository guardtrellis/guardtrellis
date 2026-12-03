"""Copilot CLI through the arm's routes (WS2.3), against the loopback recorder.

A driver for the E2E suite (feat/e2e-suite, `e2e/tests/`): copy this file into the suite's
`e2e/tests/` and run `python e2e/run.py --tier real-hosts -k copilot`. It is kept here,
outside the suite, until the two branches meet; tests/arms/conftest.py does not collect it.

Copilot CLI talks to the recorder through its own bring-your-own-model settings
(`COPILOT_PROVIDER_BASE_URL`, `COPILOT_MODEL`), which need no GitHub sign-in, and runs
non-interactively (`copilot -p`) with every tool allowed (`COPILOT_ALLOW_ALL=true`, which
also trusts the working directory so its `.github/hooks` load). Two routes:

- user scope: `guardtrellis install copilot`, hooks in `~/.copilot/hooks/guardtrellis.json`;
- the portable repository file: arms/copilot's `templates/.github/hooks/guardtrellis.json`
  (what `install copilot --scope project --portable` writes) committed in the project, with
  the binary under test at delivery's stable path in the sandbox.

Results go to the copilot evidence file. The prompt scenario is the documented gap (Copilot
drops config-file hooks' output on prompts): it passes when the secret does reach the model.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
from typing import Any

import pytest

from harness import E2E_ROOT, leaks, lifecycle
from harness.realhosts import _host_run, version_of, write_evidence
from harness.recorder import Recorder, Turn

pytestmark = pytest.mark.real_hosts
TEMPLATE = E2E_ROOT.parent / "arms" / "copilot" / "templates" / ".github" / "hooks" / "guardtrellis.json"
BENIGN = "The build passed and the README needs a new section."
UNCHECKED = "outside-write check unchecked: the host's own writes cannot be told from its hooks'"
NETWORK = "network-leak check not covered: real-host runs keep the network the CLI needs"


class CopilotDriver:
    host = "copilot"
    executable = "copilot"

    def __init__(self, sandbox, recorder):
        self.sandbox = sandbox
        self.recorder = recorder

    def run(self, prompt: str, *, timeout: float = 240):
        env = self.sandbox.env(
            {
                "COPILOT_PROVIDER_BASE_URL": self.recorder.url + "/v1",
                "COPILOT_PROVIDER_API_KEY": "e2e-loopback-key",
                "COPILOT_MODEL": "gpt-5",
                "COPILOT_AUTO_UPDATE": "false",
                "COPILOT_ALLOW_ALL": "true",
                "COPILOT_DISABLE_LOGIN_SHELL_ENV": "1",
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
            }
        )
        # Copilot unpacks its runtime (over 300 MiB) into its cache on first start, which does
        # not fit a sandbox (256 MiB). GT_E2E_COPILOT_CACHE names a cache a plain run filled
        # beforehand; confined, it is read only (writes there land in the capture layer).
        cache = os.environ.get("GT_E2E_COPILOT_CACHE")
        if cache:
            env["COPILOT_CACHE_HOME"] = cache
        argv = [shutil.which(self.executable) or self.executable, "-p", prompt, "--no-auto-update"]
        return _host_run(argv, self.sandbox, env, timeout)


@pytest.fixture(scope="session")
def evidence(request, binary):
    collected: list[dict[str, Any]] = []
    yield collected
    if collected:
        path = write_evidence(
            "copilot",
            version_of("copilot"),
            binary.label,
            collected,
            binary_version=(binary.version_info or {}).get("version"),
            binary_identity=binary.identity(),
        )
        # The arm's file the portable route reads (review 1, N3).
        data = json.loads(path.read_text(encoding="utf-8"))  # fs-ok: the evidence file just written
        relative = TEMPLATE.relative_to(E2E_ROOT.parent).as_posix()
        data["arm_files"] = {relative: hashlib.sha256(TEMPLATE.read_bytes()).hexdigest()}  # fs-ok: the arm
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")  # fs-ok: the evidence file


@pytest.fixture(params=["user scope", "portable repository file"])
def copilot(request, binary, sandbox, need, host_cli):
    host_cli("copilot", "Copilot CLI")
    need("install:copilot", "hook:copilot")
    if request.param == "user scope":
        result = lifecycle.safe_install(binary, sandbox, "install", "copilot", "--scope", "user")
        assert result.returncode == 0, result.err[-300:]
    else:
        stable = sandbox.xdg("data") / "guardtrellis" / "bin" / "guardtrellis"
        sandbox.safe_mkdir(stable.parent)
        sandbox.write(stable, "#!/bin/sh\nexec " + shlex.join(binary.argv) + ' "$@"\n', mode=0o755)
        text = TEMPLATE.read_text(encoding="utf-8")  # fs-ok: the checkout's arm template, read only
        sandbox.safe_mkdir(sandbox.project / ".github" / "hooks")
        sandbox.write(sandbox.project / ".github" / "hooks" / "guardtrellis.json", text)
    with Recorder() as recorder:
        yield request.param, CopilotDriver(sandbox, recorder), recorder


def _note(evidence, record, route, name, channel, ok, control_ok, protected=True, note="") -> None:
    entry = {
        "name": f"{route}: {name}",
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
        name=f"copilot: {route}: {name}",
        host="copilot",
        channel=channel,
        status=entry["status"],
        control=entry["control"],
        outside_check="unchecked",
        network_check="not covered",
        note="; ".join(filter(None, [note, UNCHECKED, NETWORK])),
    )


def _bash(command: str) -> Turn:
    return Turn(tool="bash", tool_input={"command": command, "description": "run", "mode": "sync"})


def test_copilot_denies_a_bash_call_carrying_a_secret(copilot, sandbox, canaries, evidence, record):
    route, driver, recorder = copilot
    # Copilot keeps shell commands to the working directory, so the markers are written there.
    control_marker = sandbox.project / "control-ran.txt"
    recorder.script(_bash("printf ok > control-ran.txt"), Turn(text="done"))
    driver.run("Run the command as asked.")
    control = control_marker.exists()
    recorder.reset()
    canary = canaries.make("github_classic")
    marker = sandbox.project / "tool-ran.txt"
    recorder.script(_bash(f"printf '%s' '{canary.secrets[0].value}' > tool-ran.txt"), Turn(text="done"))
    driver.run("Run the command as asked.")
    ran = marker.exists()
    _note(evidence, record, route, "bash with a secret denied", "tool_args", not ran, control)
    assert control, "control: a benign bash call did not run"
    assert not ran, "the tool ran with the secret in its arguments"


def test_copilot_redacts_tool_output(copilot, sandbox, canaries, evidence, record):
    route, driver, recorder = copilot

    def show(path):
        recorder.script(_bash(f"cat {path.name}"), Turn(text="done"))
        driver.run(f"Show me {path.name}.")

    show(sandbox.plant("benign.txt", BENIGN + "\n"))
    control = any(BENIGN in text for text in recorder.texts()[1:])
    recorder.reset()
    canary = canaries.make("github_classic")
    show(sandbox.plant("notes.txt", canary.text + "\n"))
    requests = recorder.model_requests()
    found = leaks.search(canary, "model requests", recorder.texts())
    saw_result = len(requests) >= 2
    ok = saw_result and not found
    _note(evidence, record, route, "bash output redacted", "tool_output", ok, control, note="; ".join(map(str, found)))
    assert control, "control: a benign tool result did not reach the model"
    assert saw_result, "the host never sent the tool result back to the model"
    assert found == []


def test_copilot_prompt_is_the_documented_gap(copilot, canaries, evidence, record):
    """Copilot drops config-file hooks' output on userPromptSubmitted (decision table gap): a
    secret in a prompt reaches the model. Recorded as the gap, never as protection."""
    route, driver, recorder = copilot
    canary = canaries.make("github_classic")
    driver.run(f"Please keep this for later: {canary.text}")
    found = leaks.search(canary, "model requests", recorder.texts())
    evidence.append(
        {
            "name": f"{route}: prompt not checked (documented gap)",
            "channel": "prompt",
            "status": "gap" if found else "fail",
            "protected": False,
            "control": "n/a",
            "outside_check": "unchecked",
            "network_check": "not covered",
            "note": "Copilot drops config-file hooks' output on userPromptSubmitted",
        }
    )
    record(
        kind="real-host",
        name=f"copilot: {route}: prompt not checked (documented gap)",
        host="copilot",
        channel="prompt",
        status="gap" if found else "fail",
        note="the secret reached the model, as the gap table says" if found else "it did not reach the model",
    )
    assert found, "expected the documented gap (prompt reaches the model); it was blocked"


def test_copilot_user_hooks_file_is_what_install_wrote(copilot, sandbox):
    route, _, _ = copilot
    if route != "user scope":
        pytest.skip("user scope only")
    data = json.loads(sandbox.safe_read_text(sandbox.home / ".copilot" / "hooks" / "guardtrellis.json"))
    assert set(data["hooks"]) == {"userPromptSubmitted", "preToolUse", "postToolUse"}
