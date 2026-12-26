"""Ordinary ``check``: the 0.2.1 detectors by default, the opt-ins, and incomplete checks.

Each case checks exit status, stdout and stderr separately (Sahil, 12 Dec).
"""

import base64
import json

import pytest

from guardtrellis import Action, Result, Stage, _cli, _secret_formats
from guardtrellis.models import Finding
from tests.test_cli import capture, run

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.Q2hhbmdlTWVQbGVhc2VYeXo3NDkyMEFiY2Q"
OPENAI = "sk-proj-" + "Ab3dE" * 9
STRIPE = "sk_test_" + "Q" * 24
SECRETS = ["check", "--stdin", "--stage", "input", "--policy", "secrets"]
CHECKED = [*SECRETS, "--output", "checked-text"]
# More encoded-looking runs than the encoded pass reads: the default profile notes
# coverage_partial_encoded and would otherwise accept the text.
DECOYS = "\n".join(
    "note: " + base64.b64encode(f"release notes for build {index:012d}".encode()).decode()
    for index in range(_secret_formats.MAX_ENCODED_CANDIDATES + 5)
)


# --- The guide's three examples, as documented in docs/cli.md -------------------------


def test_ordinary_check_runs_the_0_2_1_detectors():
    text = f"token {JWT}\nkey {OPENAI}\n".encode()
    proc = run(CHECKED, text)
    assert proc.returncode == 0
    assert proc.stdout == text
    assert proc.stderr == b"stage=input action=allow findings=0 codes=\n"


def test_default_profile_warns_on_a_jwt_and_still_delivers_the_text():
    text = f"token {JWT}\n".encode()
    proc = run([*CHECKED, "--profile", "default"], text)
    assert proc.returncode == 0
    assert proc.stdout == text
    assert proc.stderr == b"stage=input action=warn findings=1 codes=secret_jwt profile=default\n"


def test_default_profile_blocks_a_prefixed_key_and_withholds_the_text():
    proc = run([*CHECKED, "--profile", "default"], f"key {OPENAI}\n".encode())
    assert proc.returncode == 1
    assert proc.stdout == b""
    assert proc.stderr == (
        b"stage=input action=block findings=1 codes=secret_openai_api_key profile=default\n"
    )


def test_a_strict_gate_reads_the_json_action_and_refuses_a_warning():
    proc = run([*SECRETS, "--profile", "default", "--format", "json"], f"token {JWT}\n".encode())
    assert proc.returncode == 0
    assert proc.stderr == b""
    report = json.loads(proc.stdout)
    assert report["result"]["action"] == "warn"
    assert [item["code"] for item in report["result"]["findings"]] == ["secret_jwt"]


def test_explicit_legacy_profile_is_the_ordinary_check_with_a_version_1_report(monkeypatch):
    argv = [*SECRETS, "--format", "json"]
    plain = capture(monkeypatch, argv, JWT.encode())
    explicit = capture(monkeypatch, [*argv, "--profile", "legacy-0.2"], JWT.encode())
    assert plain[0] == explicit[0] == 0
    assert plain[1] == explicit[1]
    assert json.loads(plain[1])["report_version"] == 1
    assert plain[2] == explicit[2] == b""


@pytest.mark.parametrize(
    "option", [["--profile", "strict"], ["--profile", "Default"], ["--profile=legacy"]]
)
def test_an_unknown_profile_is_invalid_configuration_before_reading(monkeypatch, option):
    status, stdout, stderr, read, _ = capture(monkeypatch, [*SECRETS, *option])
    assert status == 2
    assert stdout == b""
    assert stderr == b"guardtrellis: invalid_configuration\n"
    assert read == 0


# --- --stripe-keys, with #117's meaning (0.2.2) ----------------------------------------


def test_stripe_keys_blocks_a_test_key_with_a_version_2_report(monkeypatch):
    argv = [*SECRETS, "--format", "json", "--stripe-keys"]
    status, stdout, stderr, _, _ = capture(monkeypatch, argv, f"key {STRIPE}".encode())
    assert status == 1
    assert stderr == b""
    report = json.loads(stdout)
    assert report["report_version"] == 2
    assert report["options"] == {
        "connection_strings": False,
        "phone_mode": None,
        "stripe_keys": True,
    }
    assert [item["code"] for item in report["result"]["findings"]] == ["secret_stripe_secret_test"]
    assert STRIPE.encode() not in stdout


def test_without_stripe_keys_the_ordinary_check_lets_a_test_key_through(monkeypatch):
    status, stdout, stderr, _, _ = capture(monkeypatch, SECRETS, f"key {STRIPE}".encode())
    assert status == 0
    assert stdout == b"stage=input action=allow findings=0 codes=\n"
    assert stderr == b""


def test_stripe_keys_marks_human_reports_including_wrapper_errors(monkeypatch):
    status, stdout, stderr, _, _ = capture(monkeypatch, [*SECRETS, "--stripe-keys"], b"\xff")
    assert status == 2
    assert stdout == b"stage=input error=invalid_encoding stripe_keys=true\n"
    assert stderr == b""
    both = [*SECRETS, "--stripe-keys", "--profile", "default", "--format", "json"]
    status, stdout, stderr, _, _ = capture(monkeypatch, both, b"plain")
    assert status == 0
    assert json.loads(stdout)["options"] == {
        "connection_strings": False,
        "phone_mode": None,
        "stripe_keys": True,
        "profile": "default",
    }


@pytest.mark.parametrize(
    "option", [["--stripe-keys=true"], ["--stripe-keys", "--stripe-keys"], ["--stripe-keys", "1"]]
)
def test_stripe_keys_is_a_valueless_flag(monkeypatch, option):
    status, stdout, stderr, read, _ = capture(monkeypatch, [*SECRETS, *option])
    assert status == 2
    assert stdout == b""
    assert stderr == b"guardtrellis: invalid_command\n"
    assert read == 0


# --- An incomplete check never passes ----------------------------------------------------


@pytest.mark.parametrize("policy", ["secrets", "privacy"])
def test_partial_coverage_exits_3_without_checked_text(monkeypatch, policy):
    argv = [*CHECKED[:5], policy, "--output", "checked-text", "--profile", "default"]
    text = (DECOYS + "\nmail demo@example.org").encode()
    status, stdout, stderr, _, _ = capture(monkeypatch, argv, text)
    assert status == 3
    assert stdout == b""
    assert b"coverage_partial_encoded" in stderr
    assert stderr.count(b"\n") == 1


def test_partial_coverage_in_metadata_mode_exits_3(monkeypatch):
    argv = [*SECRETS, "--profile", "default", "--format", "json"]
    status, stdout, stderr, _, _ = capture(monkeypatch, argv, DECOYS.encode())
    assert status == 3
    report = json.loads(stdout)
    assert report["result"]["action"] == "warn"
    assert [item["code"] for item in report["result"]["findings"]] == ["coverage_partial_encoded"]
    assert stderr == b""


@pytest.mark.parametrize("profile", [[], ["--profile", "default"]])
@pytest.mark.parametrize("action", [Action.ALLOW, Action.WARN, Action.REDACT])
@pytest.mark.parametrize(
    "code",
    ["coverage_partial_encoded", "stripe_key_limit_exceeded", "scanner_error", "deadline_exceeded"],
)
def test_any_incomplete_code_withholds_text_in_either_profile(monkeypatch, profile, action, code):
    def incomplete(config, text):
        return Result(action, Stage.INPUT, text, (Finding(code),))

    monkeypatch.setattr(_cli, "_scan", incomplete)
    status, stdout, stderr, _, _ = capture(monkeypatch, [*CHECKED, *profile], b"plain")
    assert status == 3
    assert stdout == b""
    assert f"codes={code}".encode() in stderr


def test_an_incomplete_block_stays_a_block(monkeypatch):
    def blocked(config, text):
        return Result(Action.BLOCK, Stage.INPUT, None, (Finding("coverage_partial_encoded"),))

    monkeypatch.setattr(_cli, "_scan", blocked)
    status, stdout, _, _, _ = capture(monkeypatch, CHECKED, b"plain")
    assert status == 1
    assert stdout == b""
