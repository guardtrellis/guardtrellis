"""The command dispatcher, `check --protocol 1` and `version --json` (docs/spec/hook-cli.md)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from guardtrellis import __version__, _cli, cli, policies, protocol
from guardtrellis._semver import to_semver
from guardtrellis.cli import version

REQUEST = {
    "text": "hello",
    "stage": "input",
    "profile": "secrets",
    "formattedPhones": False,
    "connectionStrings": False,
    "stripeKeys": False,
    "literals": [],
}


def streams(monkeypatch, data: bytes = b""):
    stdin, stdout, stderr = io.BytesIO(data), io.BytesIO(), io.BytesIO()
    for name, buffer in (("stdin", stdin), ("stdout", stdout), ("stderr", stderr)):
        text = io.TextIOWrapper(buffer, encoding="utf-8", write_through=True)
        monkeypatch.setattr(sys, name, text)
    return stdin, stdout, stderr


def run(*argv: str, data: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "guardtrellis", *argv], input=data, capture_output=True, timeout=60
    )


def test_version_json_is_the_documented_contract():
    proc = run("version", "--json")
    assert proc.returncode == 0 and not proc.stderr
    info = json.loads(proc.stdout)
    assert set(info) == {"version", "protocols", "hosts", "policies", "build"}
    assert info["version"] == to_semver(__version__)
    assert info["protocols"] == [1]
    assert info["hosts"] == ["claude-code", "codex", "copilot", "cursor"]
    assert info["policies"] == list(policies.policy_names())
    assert set(info["build"]) == {"frozen", "python", "platform"}
    assert info["build"]["frozen"] is False
    assert proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1


def test_version_hosts_are_the_decision_table_hosts():
    assert set(version.HOSTS) == {event.host for event in policies.host_events()}


def test_version_plain_and_bad_arguments(monkeypatch):
    _, stdout, _ = streams(monkeypatch)
    assert cli.main(["version"]) == 0
    # Text output: Windows ends the line with \r\n, as Python's own stdout does there.
    assert stdout.getvalue() == f"guardtrellis {to_semver(__version__)}{os.linesep}".encode()
    _, stdout, stderr = streams(monkeypatch)
    assert cli.main(["version", "--yaml"]) == 2
    assert stdout.getvalue() == b"" and b"usage" in stderr.getvalue()


def test_text_stdout_cannot_encode_is_escaped_not_a_crash():
    """A path in a script the Windows code page lacks, or a POSIX file name that is not
    valid UTF-8, printed by doctor or install: escaped, as Python already does on stderr,
    never a UnicodeEncodeError that loses the whole report."""
    script = (
        "import sys\n"
        "from guardtrellis import cli\n"
        "def main(args):\n"
        "    sys.stdout.write('path \\u674e \\udcff\\n')\n"
        "    return 0\n"
        "cli.main = main\n"
        "sys.argv = ['guardtrellis', 'version']\n"
        "cli.run()\n"
    )
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}  # strict, as a Windows pipe is
    proc = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, env=env, timeout=60, check=False
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    assert proc.stdout == b"path \\u674e \\udcff" + os.linesep.encode()


def test_check_protocol_1_serves_exactly_what_the_protocol_module_answers():
    raw = json.dumps(REQUEST).encode()
    proc = run("check", "--protocol", "1", data=raw)
    assert proc.returncode == 0 and not proc.stderr
    assert proc.stdout == protocol.handle(raw)
    assert run("check", "--protocol=1", data=raw).stdout == proc.stdout


def test_check_protocol_answers_an_oversized_packet_once_without_echo():
    """A13 / C03: the command's bounded reader answers one v1 error, never the input."""
    raw = json.dumps({**REQUEST, "text": "PLANTED " * 400_000}).encode()
    assert len(raw) > protocol.MAX_REQUEST_BYTES
    proc = run("check", "--protocol", "1", data=raw)
    assert proc.returncode == 0 and not proc.stderr
    assert proc.stdout.count(b"\n") == 1 and b"PLANTED" not in proc.stdout
    assert json.loads(proc.stdout) == {
        "version": 1,
        "sdkVersion": to_semver(__version__),
        "action": "error",
        "findings": [{"code": "packet_limit_exceeded", "start": 0, "end": 0}],
    }


def test_check_protocol_applies_the_effective_config_for_its_working_directory(
    monkeypatch, tmp_path
):
    """The hooks' decision path includes the effective config (managed floors, allowlist,
    inline suppressions): `check --protocol 1` loads it for its working directory and the
    profile's policy. A config that cannot be used fails closed, so a warning blocks."""
    from guardtrellis.cli import _config
    from guardtrellis.config import load_effective

    user = tmp_path / "user"
    user.mkdir()
    (user / "config.toml").write_text("this is [not toml", encoding="utf-8")
    calls = []

    def load(cwd, policy):
        calls.append((cwd, policy))
        effective = load_effective(None, policy=policy, managed_file=tmp_path / "x", user_dir=user)
        return _config.Settings(policy=effective.policy.name, config=effective)

    monkeypatch.setattr(_config, "load", load)
    monkeypatch.chdir(tmp_path)
    request = {**REQUEST, "profile": "privacy", "text": "fictional\u200bdraft"}
    _, stdout, _ = streams(monkeypatch, json.dumps(request).encode())
    assert cli.main(["check", "--protocol", "1"]) == 0
    response = json.loads(stdout.getvalue())
    assert response["action"] == "block"
    assert [item["code"] for item in response["findings"]] == ["invisible_control"]
    assert calls == [(str(tmp_path), "privacy")]


def test_check_protocol_masks_or_blocks_a_secret_without_echoing_it():
    secret = "ghp_" + "Z9y8" * 9
    # A draft (stage input) comes back masked; the same text read as content is blocked.
    for stage, action in (("input", "redact"), ("retrieval", "block")):
        request = {**REQUEST, "text": secret, "stage": stage}
        proc = run("check", "--protocol", "1", data=json.dumps(request).encode())
        response = json.loads(proc.stdout)
        assert response["action"] == action and secret not in proc.stdout.decode()


@pytest.mark.parametrize("requested", ["2", "0", "one", ""])
def test_check_unsupported_protocol_is_an_error_response_and_exit_2(requested):
    proc = run("check", "--protocol", requested, data=json.dumps(REQUEST).encode())
    assert proc.returncode == 2
    response = json.loads(proc.stdout)
    assert response["action"] == "error"
    assert [item["code"] for item in response["findings"]] == ["unsupported_protocol"]
    assert __version__.encode() in proc.stderr


@pytest.mark.parametrize(
    "argv",
    [
        ["check", "--protocol"],
        ["check", "--protocol", "1", "--stdin"],
        ["check", "--stdin", "--protocol", "1"],
        ["check", "--protocol", "1", "--protocol", "1"],
    ],
)
def test_check_protocol_with_other_arguments_is_rejected(monkeypatch, argv):
    stdin, stdout, stderr = streams(monkeypatch, json.dumps(REQUEST).encode())
    assert cli.main(argv) == 2
    response = json.loads(stdout.getvalue())
    assert [item["code"] for item in response["findings"]] == ["invalid_command"]
    assert stdin.tell() == 0 and b"usage" in stderr.getvalue()


def test_check_protocol_malformed_request_writes_nothing_and_exits_2():
    proc = run("check", "--protocol", "1", data=b"{not json")
    assert proc.returncode == 2 and proc.stdout == b""


def test_legacy_check_path_is_unchanged_through_both_entry_points(monkeypatch):
    argv = ["check", "--stdin", "--stage", "tool", "--policy", "secrets", "--format", "json"]
    outputs = []
    for entry in (_cli.main, cli.main, _cli.check_main):
        stdout = io.BytesIO()
        monkeypatch.setattr(
            sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"plain"), isatty=lambda: False)
        )
        monkeypatch.setattr(sys, "stdout", SimpleNamespace(buffer=stdout, isatty=lambda: False))
        assert entry(argv) == 0
        outputs.append(stdout.getvalue())
    assert outputs[0] == outputs[1] == outputs[2]
    assert json.loads(outputs[0])["result"]["action"] == "allow"


def test_check_help_is_exactly_the_0_2_1_help_and_top_level_help_lists_commands():
    check_help = run("check", "--help")
    assert check_help.returncode == 0 and check_help.stdout == _cli._HELP
    overview = run("--help")
    assert overview.returncode == 0 and overview.stdout.endswith(_cli._HELP)
    for command in cli.COMMANDS:
        assert f"\n  {command} ".encode() in overview.stdout
    assert run("--version").stdout == f"guardtrellis {to_semver(__version__)}\n".encode()


@pytest.mark.parametrize("argv", [[], ["frobnicate"], ["Hook"], ["checks"]])
def test_unknown_commands_keep_the_0_2_1_error(argv):
    proc = run(*argv)
    assert proc.returncode == 2 and proc.stdout == b""
    assert proc.stderr == b"guardtrellis: invalid_command\n"
