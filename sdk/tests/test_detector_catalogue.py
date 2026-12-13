"""The detector catalogue covers every finding code the SDK can emit, and nothing else."""

from __future__ import annotations

import ast
import base64
import json
import re
from pathlib import Path

import pytest
from _secret_corpus import benign_cases, evasion_cases, pii_cases, regression_cases, secret_cases

from guardtrellis import (
    Guard,
    InvisibleScanner,
    JSONScanner,
    LiteralScanner,
    PIIScanner,
    SecretScanner,
    Stage,
    ToolGuard,
    _connection_strings,
    _pii_checksums,
    _secret_formats,
    _stripe_keys,
    engine,
    guard,
)
from guardtrellis.detectors import (
    CLASS_BY_CODE,
    FINDING_CLASSES,
    MAX_CHUNK_CHARS,
    finding_class,
    pii,
    secrets,
)
from guardtrellis.detectors.catalogue import STRIPE_CODES, URI_CODES

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "guardtrellis"
SPEC = ROOT.parent / "docs" / "spec" / "decision-table.json"
CATALOGUE_DOC = ROOT / "docs" / "detector_catalogue.md"
# Where each emitter takes its code.
CODE_ARGUMENT = {"Finding": 0, "_JSONProblem": 0, "_error": 1, "fail": 2}
# Calls that pass a code computed elsewhere, and where those codes come from.
DYNAMIC_SITES = {
    ("_connection_strings.py", "code"),  # _CODES values (URI_CODES)
    ("_stripe_keys.py", "_CODES[match.group()]"),  # STRIPE_CODES
    ("_secret_formats.py", "COVERAGE_PARTIAL_ENCODED"),
    ("_secret_formats.py", "COVERAGE_PARTIAL_JSON"),
    # The default pack's Stripe live keys and connection URIs: the opt-in families' codes
    # (_STRIPE_LIVE values in STRIPE_CODES, _URI_FAMILIES codes in URI_CODES).
    ("_secret_formats.py", "code"),
    # Tokens found in joined string literals, mapped back: the direct pass's codes.
    ("_secret_formats.py", "finding.code"),
    ("json_check.py", "str(problem)"),  # _JSONProblem literals
    ("guard.py", "code"),  # _error and fail literals at their call sites
    ("scanners.py", "finding.code"),  # view findings mapped back, codes unchanged
    ("scanners.py", "code"),  # the masking pass's merged spans of one code, unchanged
    ("scanners.py", "OVER_CAP"),  # guard.OVER_CAP: the marker after capped findings
    ("scanners.py", "FINDING_LIMIT_EXCEEDED"),  # guard.FINDING_LIMIT_EXCEEDED (0.2.1 mode)
    ("engine.py", "OVER_CAP"),  # guard.OVER_CAP
    ("engine.py", "SCANNER_ERROR"),  # engine.SCANNER_ERROR: a detector failed
    ("engine.py", "SCAN_BUDGET_EXCEEDED"),  # engine.SCAN_BUDGET_EXCEEDED: text left unread
    ("engine.py", "item.code"),  # detector findings mapped back, codes unchanged
    ("engine.py", "code"),  # merged spans of one detector's code, unchanged
    ("protocol.py", "OVER_CAP"),  # guard.OVER_CAP in a protocol response's capped list
}


def _template(node: ast.JoinedStr) -> str:
    return "".join(part.value if isinstance(part, ast.Constant) else "{}" for part in node.values)


def _emitted() -> tuple[set[str], set[str], set[tuple[str, str]]]:
    literals: set[str] = set()
    templates: set[str] = set()
    dynamic: set[tuple[str, str]] = set()
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            index = CODE_ARGUMENT.get(name or "")
            if index is None or len(node.args) <= index:
                continue
            argument = node.args[index]
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                literals.add(argument.value)
            elif isinstance(argument, ast.JoinedStr):
                templates.add(_template(argument))
            else:
                dynamic.add((path.name, ast.unparse(argument)))
    return literals, templates, dynamic


def _expansions() -> dict[str, set[str]]:
    secret_names = {*secrets.CORE, *secrets.PREFIXED, *secrets.CONTEXTUAL, *secrets.WEAK}
    return {
        "secret_{}": {f"secret_{n}" for n in secret_names | set(secrets.ASSIGNMENTS)},
        "pii_{}": {f"pii_{n}" for n in pii.PATTERNS},
        "secret_encoded_{}": {f"secret_encoded_{n}" for n in secret_names | {"private_key"}},
    }


def _every_emittable_code() -> set[str]:
    literals, templates, dynamic = _emitted()
    expansions = _expansions()
    assert templates == set(expansions), "a new f-string code family needs an expansion here"
    assert dynamic == DYNAMIC_SITES, "a new computed code needs a source in DYNAMIC_SITES"
    codes = set(literals)
    for family in expansions.values():
        codes |= family
    codes |= set(_connection_strings._CODES.values()) | set(_stripe_keys._CODES.values())
    codes.add(_secret_formats.COVERAGE_PARTIAL_ENCODED)
    codes.add(_secret_formats.COVERAGE_PARTIAL_JSON)
    codes |= {guard.OVER_CAP, guard.FINDING_LIMIT_EXCEEDED}
    codes |= {engine.SCANNER_ERROR, engine.SCAN_BUDGET_EXCEEDED}
    return codes


def test_the_default_packs_codes_are_the_opt_in_families_codes():
    from guardtrellis import _secret_formats as formats

    assert set(formats._STRIPE_LIVE.values()) <= set(STRIPE_CODES)
    assert {code for _, code in formats._URI_FAMILIES.values()} <= set(URI_CODES)


def test_every_code_the_sdk_can_emit_is_catalogued_and_nothing_else_is():
    codes = _every_emittable_code()
    assert codes - set(CLASS_BY_CODE) == set(), "uncatalogued codes"
    assert set(CLASS_BY_CODE) - codes == set(), "catalogued codes nothing emits"


def test_every_code_maps_to_exactly_one_decision_table_class():
    assert FINDING_CLASSES == (
        "secret",
        "secret_weak",
        "pii",
        "invisible",
        "sensitive_path",
        "coverage_partial",
        "over_cap",
        "scan_error",
    )
    assert set(CLASS_BY_CODE.values()) <= set(FINDING_CLASSES)
    if SPEC.exists():  # the platform checkout: compare with the protected spec itself
        spec = json.loads(SPEC.read_text(encoding="utf-8"))
        assert tuple(spec["finding_classes"]) == FINDING_CLASSES


def test_catalogue_is_read_only():
    with pytest.raises(TypeError):
        CLASS_BY_CODE["secret_new"] = "pii"  # type: ignore[index]


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("secret_jwt", "secret_weak"),
        ("secret_google_api_key", "secret_weak"),
        ("secret_encoded_jwt", "secret_weak"),
        ("secret_credential_assignment", "secret_weak"),
        ("secret_bearer_token", "secret_weak"),
        ("secret_github_classic", "secret"),
        ("secret_twilio_api_key", "secret"),
        ("secret_encoded_private_key", "secret"),
        ("secret_postgresql_uri", "secret"),
        ("secret_stripe_secret_live", "secret"),
        ("pii_card", "pii"),
        ("invisible_control", "invisible"),
        ("coverage_partial_encoded", "coverage_partial"),
        ("finding_limit_exceeded", "over_cap"),
        ("scanner_error", "scan_error"),
        ("json_invalid", "scan_error"),
    ],
)
def test_known_codes_have_their_documented_class(code, expected):
    assert finding_class(code) == CLASS_BY_CODE[code] == expected


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("secret_something_new", "secret"),
        ("pii_something_new", "pii"),
        ("coverage_partial_new_pass", "scan_error"),
        ("something_else", "scan_error"),
        ("", "scan_error"),
    ],
)
def test_unknown_codes_fall_back_by_prefix_then_fail_closed(code, expected):
    assert code not in CLASS_BY_CODE
    assert finding_class(code) == expected


def test_scanner_weak_decision_follows_the_catalogue():
    weak = {code for code, kind in CLASS_BY_CODE.items() if kind == "secret_weak"}
    assert _secret_formats.WEAK_CODES == weak


def test_opt_in_family_codes_match_their_modules():
    assert set(URI_CODES) == set(_connection_strings._CODES.values())
    assert set(STRIPE_CODES) == set(_stripe_keys._CODES.values())


def test_engine_chunk_limit_matches_the_size_limited_detectors():
    assert MAX_CHUNK_CHARS == _connection_strings.MAX_TEXT_CHARS == _stripe_keys.MAX_TEXT_CHARS


def test_old_import_paths_still_reach_the_moved_data():
    assert _secret_formats.PREFIXED is secrets.PREFIXED
    assert _secret_formats.ASSIGNMENTS is secrets.ASSIGNMENTS
    assert _secret_formats.WEAK is secrets.WEAK
    assert _secret_formats.CONTEXTUAL is secrets.CONTEXTUAL
    assert SecretScanner._patterns is secrets.CORE
    assert SecretScanner._pem is secrets.PRIVATE_KEY_HEADER
    assert PIIScanner._patterns is pii.PATTERNS
    assert _pii_checksums._CARD_RANGES is pii.CARD_RANGES
    assert _pii_checksums._IBAN_LENGTHS is pii.IBAN_LENGTHS
    assert _pii_checksums._D is pii.VERHOEFF_D and _pii_checksums._P is pii.VERHOEFF_P
    for name in ("find_prefixed", "find_assignments", "find_encoded", "normalized_view"):
        assert callable(getattr(_secret_formats, name))


# --- Dynamic cross-check: what the scanners actually emit on the corpora -------------


def _texts() -> list[str]:
    cases = [*secret_cases(), *evasion_cases(), *regression_cases(), *pii_cases()]
    texts = [case.text for case in cases] + benign_cases()
    decoys = "\n".join(
        "note: " + base64.b64encode(f"decoy sentence {i:04d}".encode()).decode()
        for i in range(_secret_formats.MAX_ENCODED_CANDIDATES + 2)
    )
    flood = " ".join(f"user{i}@corp.io" for i in range(300))  # over the finding cap
    return [*texts, decoys, flood, "x" * (MAX_CHUNK_CHARS + 1)]


def test_codes_emitted_on_the_corpora_are_all_catalogued():
    scanners = [
        SecretScanner(
            connection_strings=True,
            extended_uris=True,
            stripe_keys=True,
            credential_assignments=True,
        ),
        SecretScanner(credential_assignments=True),
        SecretScanner(profile="legacy-0.2"),
        PIIScanner(formats=list(pii.PATTERNS)),
        InvisibleScanner(),
        LiteralScanner(["internal-only"]),
        JSONScanner(),
    ]
    seen: set[str] = set()
    for text in _texts():
        for scanner in scanners:
            seen.update(f.code for f in scanner.scan(text, stage=Stage.INPUT).findings)
    seen.update(f.code for f in Guard(max_chars=4).scan("too long").findings)
    seen.update(f.code for f in ToolGuard({}).validate("missing", "{}").validation.findings)
    assert seen - set(CLASS_BY_CODE) == set()
    # The run reaches every class the SDK emits today (sensitive_path arrives with path rules).
    assert {CLASS_BY_CODE[code] for code in seen} == set(FINDING_CLASSES) - {"sensitive_path"}


# --- The human-readable catalogue lists the same mapping --------------------------------

_ROW = re.compile(r"^\| `(?P<code>[a-z0-9_]+)` \| (?P<cls>[a-z_]+) \|", re.MULTILINE)


def test_catalogue_document_lists_exactly_the_mapping():
    rows = {m["code"]: m["cls"] for m in _ROW.finditer(CATALOGUE_DOC.read_text(encoding="utf-8"))}
    assert rows == dict(CLASS_BY_CODE)


def test_guard_still_accepts_every_catalogued_code_as_a_finding_identifier():
    identifier = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,63}\Z")
    assert all(identifier.fullmatch(code) for code in CLASS_BY_CODE)


def test_every_pattern_match_contains_one_of_its_hints():
    # Hints gate whether a pattern runs at all, so a hint that a match can lack would
    # silently disable detection. Check every match on every corpus text and its view.
    patterns = {
        **secrets.PREFIXED,
        **{name: pattern for name, (pattern, _) in secrets.CONTEXTUAL.items()},
        **secrets.WEAK,
        **secrets.ASSIGNMENTS,
    }
    assert set(patterns) == set(secrets.HINTS)
    texts = _texts()
    texts += [_secret_formats.normalized_view(text).text for text in texts]
    matched = set()
    for text in texts:
        for name, pattern in patterns.items():
            for match in pattern.finditer(text):
                found = match.group().lower() if name in secrets.CASE_INSENSITIVE else match.group()
                assert any(hint in found for hint in secrets.HINTS[name]), name
                matched.add(name)
    assert matched == set(patterns)
