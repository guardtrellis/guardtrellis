"""Pattern data and validators for secrets and PII. Scanners in scanners.py read from here."""

from .profiles import DEFAULT, LEGACY, PROFILES, Profile

__all__ = ["DEFAULT", "LEGACY", "PROFILES", "Profile"]
