"""Detector profiles: which generation of detectors a scanner runs.

``default`` is the current detection pack. ``legacy-0.2`` reproduces the 0.2.1 detectors
exactly, so the frozen historical evaluations keep measuring what they measured. It is a
detector profile, not a hook policy (see docs/spec/decision-table.md).
"""

from __future__ import annotations

from typing import Final, Literal

Profile = Literal["default", "legacy-0.2"]

DEFAULT: Final = "default"
LEGACY: Final = "legacy-0.2"
PROFILES: Final[tuple[str, ...]] = (DEFAULT, LEGACY)

# The PII formats and default selection that 0.2.1 shipped.
LEGACY_PII_FORMATS: Final[tuple[str, ...]] = ("email", "phone", "ssn")
DEFAULT_PII_FORMATS: Final[tuple[str, ...]] = ("email", "phone", "ssn", "card", "iban")


def check_profile(profile: object) -> str:
    if not isinstance(profile, str) or profile not in PROFILES:
        raise ValueError("profile must be 'default' or 'legacy-0.2'")
    return profile
