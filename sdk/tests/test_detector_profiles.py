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
    assert legacy.action == Action.ALLOW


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


SCANNERS = {"SecretScanner", "PIIScanner"}
# Example recipes take their guard as a keyword; a runner that leaves it out measures the
# recipe's own default-profile policy.
RECIPE_GUARDS = {"check_query": "query_guard", "run_workflow": "result_guard"}


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _pinned(call: ast.Call) -> bool:
    return any(
        keyword.arg == "profile"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value == "legacy-0.2"
        for keyword in call.keywords
    )


def unpinned_uses(source: str, filename: str) -> list[str]:
    """Every way code could reach the default detectors instead of legacy-0.2."""
    tree = ast.parse(source, filename=filename)
    called = {id(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
    problems = []
    for node in ast.walk(tree):
        where = f"{filename}:{getattr(node, 'lineno', '?')}"
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name in SCANNERS and not _pinned(node):
                problems.append(f"{where}: {name}(...) without profile='legacy-0.2'")
            guard = RECIPE_GUARDS.get(name or "")
            if guard and all(keyword.arg != guard for keyword in node.keywords):
                problems.append(f"{where}: {name}(...) without an explicit {guard}")
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
            name = _name(node)
            if name in SCANNERS and id(node) not in called:
                problems.append(f"{where}: {name} passed around, so its profile is unchecked")
            if isinstance(node, ast.Attribute) and node.attr.endswith("_POLICY"):
                problems.append(f"{where}: {node.attr} read from a recipe")
    return problems


def _frozen_runner_files() -> list[Path]:
    files = []
    for path in sorted((ROOT / "evaluation").rglob("*.py")):
        relative = path.relative_to(ROOT / "evaluation")
        if relative.parts[0] not in CURRENT_EVALUATIONS:
            files.append(path)
    return files


def test_every_frozen_evaluation_selects_the_legacy_profile_explicitly():
    problems = []
    calls = 0
    for path in _frozen_runner_files():
        source = path.read_text(encoding="utf-8")
        calls += sum(
            isinstance(node, ast.Call) and _name(node.func) in SCANNERS
            for node in ast.walk(ast.parse(source))
        )
        problems += unpinned_uses(source, str(path.relative_to(ROOT)))
    assert calls > 30
    assert problems == []


# --- Review of #15, nit 6: the pin check sees more than bare-name calls ------------------


@pytest.mark.parametrize(
    "source",
    [
        "import guardtrellis\nguardtrellis.SecretScanner()",
        "import guardtrellis as gt\ngt.PIIScanner(formats=['email'])",
        "from functools import partial\nfrom guardtrellis import SecretScanner\n"
        "make = partial(SecretScanner, action=None)",
        "scanners = [cls() for cls in (SecretScanner, PIIScanner)]",
        "guard = handoff.RETURN_POLICY",
        "result = decoded_query.check_query('search', '{}')",
        "result = handoff.run_workflow('lookup', '{}', a, b, c)",
    ],
    ids=["module-call", "alias-call", "partial", "class-reference", "policy", "recipe", "workflow"],
)
def test_the_pin_check_flags_every_way_a_runner_could_reach_default_detectors(source):
    assert unpinned_uses(source, "runner.py") != []


@pytest.mark.parametrize(
    "source",
    [
        "SecretScanner(profile='legacy-0.2')",
        "guardtrellis.PIIScanner(formats=['email'], profile='legacy-0.2')",
        "module.SECRET_POLICY = Guard(tool_scanners=[SecretScanner(profile='legacy-0.2')])",
        "decoded_query.check_query('search', '{}', query_guard=recorded)",
        "handoff.run_workflow('lookup', '{}', a, b, c, result_guard=guard)",
        "from guardtrellis import PIIScanner, SecretScanner",
    ],
)
def test_the_pin_check_accepts_pinned_and_explicit_uses(source):
    assert unpinned_uses(source, "runner.py") == []
