"""The legacy-0.2 detector profile reproduces 0.2.1; frozen evaluations select it explicitly."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from _secret_corpus import evasion_cases, pii_cases, secret_cases

from guardtrellis import Action, Guard, PIIScanner, SecretScanner, Stage
from guardtrellis.detectors import DEFAULT, LEGACY, PROFILES

ROOT = Path(__file__).resolve().parents[1]
# Evaluations measured against 0.2.1 or earlier. New measurement suites are not frozen.
CURRENT_EVALUATIONS = {"readiness_v2"}
LEGACY_SECRET_CODES = {
    "secret_github_classic",
    "secret_github_fine_grained",
    "secret_aws_access_key_id",
    "secret_private_key",
}


def test_profiles_are_named_as_in_the_decision_table():
    assert PROFILES == (DEFAULT, LEGACY) == ("default", "legacy-0.2")
    assert SecretScanner().profile == PIIScanner().profile == "default"


@pytest.mark.parametrize("profile", ["", "legacy", "0.2.1", None, 2])
def test_unknown_profiles_are_rejected(profile):
    with pytest.raises(ValueError):
        SecretScanner(profile=profile)
    with pytest.raises(ValueError):
        PIIScanner(profile=profile)


@pytest.mark.parametrize(
    "options",
    [{"extended_uris": True}, {"credential_assignments": True}, {"normalize": True}],
)
def test_legacy_secret_profile_refuses_options_that_did_not_exist(options):
    with pytest.raises(ValueError):
        SecretScanner(profile="legacy-0.2", **options)


@pytest.mark.parametrize("name", ["card", "iban", "aadhaar", "pan", "in_mobile"])
def test_legacy_pii_profile_refuses_formats_that_did_not_exist(name):
    with pytest.raises(ValueError):
        PIIScanner(formats=[name], profile="legacy-0.2")


@pytest.mark.parametrize("case", secret_cases(), ids=lambda c: c.id)
def test_legacy_secret_profile_finds_only_the_021_formats(case):
    check = SecretScanner(profile="legacy-0.2").scan(case.text, stage=Stage.INPUT)
    codes = {finding.code for finding in check.findings}
    assert codes <= LEGACY_SECRET_CODES
    assert bool(codes) == (case.profile == "default" and case.id in _LEGACY_FORMAT_IDS)


_LEGACY_FORMAT_IDS = {
    "github_classic",
    "github_fine_grained",
    "aws_access_key_id",
    "pem_rsa",
    "gcp_service_account",  # a PKCS #8 PEM envelope inside JSON
}


@pytest.mark.parametrize("case", evasion_cases(), ids=lambda c: c.id)
def test_legacy_secret_profile_does_not_normalise_or_decode(case):
    legacy = SecretScanner(profile="legacy-0.2").scan(case.text, stage=Stage.INPUT)
    # 0.2.1 already saw through a leading byte-order mark and CRLF line ends.
    expected = Action.BLOCK if case.id in ("bom_prefixed_github", "crlf_github") else Action.ALLOW
    assert legacy.action == expected


def test_legacy_pii_profile_keeps_the_021_defaults():
    by_id = {case.id: case for case in pii_cases()}
    scanner = PIIScanner(profile="legacy-0.2")
    for case_id in ("email", "e164_phone", "ssn"):
        assert scanner.scan(by_id[case_id].text, stage=Stage.INPUT).action == Action.REDACT
    for case in pii_cases():
        if case.profile not in ("email", "phone", "ssn"):
            assert scanner.scan(case.text, stage=Stage.INPUT).action == Action.ALLOW, case.id


def test_legacy_private_key_without_footer_still_redacts_to_the_end():
    text = "x -----BEGIN PRIVATE KEY-----\nMIIB" + "a" * 200 + "\nsuffix"
    result = Guard(input_scanners=[SecretScanner(action=Action.REDACT, profile="legacy-0.2")]).scan(
        text
    )
    assert result.require_text() == "x [SECRET]"


def _scanner_calls(path: Path) -> list[ast.Call]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("SecretScanner", "PIIScanner")
    ]


def _frozen_runner_files() -> list[Path]:
    files = []
    for path in sorted((ROOT / "evaluation").rglob("*.py")):
        relative = path.relative_to(ROOT / "evaluation")
        if relative.parts[0] not in CURRENT_EVALUATIONS:
            files.append(path)
    return files


def test_every_frozen_evaluation_selects_the_legacy_profile_explicitly():
    unpinned = []
    total = 0
    for path in _frozen_runner_files():
        for call in _scanner_calls(path):
            total += 1
            pinned = any(
                keyword.arg == "profile"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value == "legacy-0.2"
                for keyword in call.keywords
            )
            if not pinned:
                unpinned.append(f"{path.relative_to(ROOT)}:{call.lineno}")
    assert total > 30
    assert unpinned == []
