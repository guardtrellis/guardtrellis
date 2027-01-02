"""How the detector data is built: the catalogue builder produces the documented table,
and the prefix helpers behind every vendor pattern match exactly what their lookbehind
form would. These run at import, so the tests call the builders themselves."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from guardtrellis.detectors import catalogue, profiles, secrets

ROOT = Path(__file__).resolve().parents[1]
CATALOGUE_DOC = ROOT / "docs" / "detector_catalogue.md"
_ROW = re.compile(r"^\| `(?P<code>[a-z0-9_]+)` \| (?P<cls>[a-z_]+) \|", re.MULTILINE)


def _documented() -> dict[str, str]:
    return {m["code"]: m["cls"] for m in _ROW.finditer(CATALOGUE_DOC.read_text(encoding="utf-8"))}


def test_building_the_catalogue_gives_exactly_the_documented_classes():
    built = catalogue._build()
    assert built == _documented()
    assert set(built.values()) <= set(catalogue.FINDING_CLASSES)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("secret_github_classic", "secret"),  # CORE
        ("secret_openai_api_key", "secret"),  # PREFIXED
        ("secret_twilio_api_key", "secret"),  # CONTEXTUAL
        ("secret_private_key", "secret"),
        ("secret_postgresql_uri", "secret"),
        ("secret_stripe_restricted_live", "secret"),
        ("secret_encoded_github_classic", "secret"),
        ("secret_encoded_private_key", "secret"),
        ("literal_match", "secret"),
        ("secret_jwt", "secret_weak"),  # WEAK
        ("secret_credential_assignment", "secret_weak"),  # ASSIGNMENTS
        ("secret_encoded_jwt", "secret_weak"),
        ("pii_email", "pii"),
        ("pii_iban", "pii"),
        ("invisible_control", "invisible"),
        ("coverage_partial_encoded", "coverage_partial"),
        ("finding_limit_exceeded", "over_cap"),
        ("over_cap", "over_cap"),
        ("event_bad_shape", "scan_error"),
        ("mask_limit_exceeded", "scan_error"),
    ],
)
def test_each_family_lands_in_its_class(code, expected):
    assert catalogue._build()[code] == expected


def test_every_scan_error_code_fails_closed_as_scan_error():
    built = catalogue._build()
    assert {code: built[code] for code in catalogue.SCAN_ERROR_CODES} == dict.fromkeys(
        catalogue.SCAN_ERROR_CODES, "scan_error"
    )


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("secret_not_yet_catalogued", "secret"),
        ("pii_not_yet_catalogued", "pii"),
        ("secretive", "scan_error"),
        ("piixel", "scan_error"),
        ("", "scan_error"),
    ],
)
def test_an_uncatalogued_code_falls_back_by_its_exact_prefix(code, expected):
    assert catalogue.finding_class(code) == expected


# --- The prefix helpers: a literal first, the boundary checked behind it -------------------

SAMPLES = [
    "gh",
    "ghgh",
    " gh",
    "agh",
    "_gh",
    "-gh",
    "9gh",
    "x-gh_gh gh",
    "\ngh\tgh",
    "éghgh",
    "sk-",
    "ask-sk-",
    "_sk-",
    "-sk-",
    "sk-sk-",
    " sk- sk-",
    ".sk-",
]


@pytest.mark.parametrize("prefix", ["gh", "sk-", "a.b"])
@pytest.mark.parametrize("boundary", [r"\w", r"[A-Za-z0-9_\-]"])
def test_after_matches_exactly_where_the_lookbehind_form_does(boundary, prefix):
    fast = re.compile(secrets._after(boundary, prefix))
    slow = re.compile(f"(?<!{boundary}){re.escape(prefix)}")
    for text in [*SAMPLES, "a.b", "xa.b", "a.ba.b", "aXb"]:
        assert [m.span() for m in fast.finditer(text)] == [m.span() for m in slow.finditer(text)], (
            text
        )


def test_after_takes_the_prefix_literally():
    pattern = re.compile(secrets._after(r"\w", "a.b"))
    assert pattern.fullmatch("a.b") and not pattern.search("aXb")


def test_a_token_prefix_needs_no_token_character_before_it():
    pattern = re.compile(secrets._token("sk-"))
    assert [m.start() for m in pattern.finditer("sk- xsk- _sk- -sk- 9sk- .sk- /sk-")] == [0, 25, 30]


# --- Profiles ---------------------------------------------------------------------------------


@pytest.mark.parametrize("profile", ["default", "legacy-0.2"])
def test_a_known_profile_is_returned_as_given(profile):
    assert profiles.check_profile(profile) == profile


@pytest.mark.parametrize("profile", [None, "", "Default", "legacy", "legacy-0.3", b"default", 1])
def test_an_unknown_profile_is_refused(profile):
    with pytest.raises(ValueError, match="profile must be 'default' or 'legacy-0.2'"):
        profiles.check_profile(profile)
