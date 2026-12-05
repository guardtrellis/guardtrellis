"""Pattern data and validators for secrets and PII. Scanners in scanners.py read from here.

- ``catalogue``: ``CLASS_BY_CODE`` and ``finding_class()``, the decision-table class of
  every finding code the SDK can emit.
- ``profiles``: ``default`` and ``legacy-0.2`` (the 0.2.1 detectors, for history).
- ``secrets`` and ``pii``: the pattern data.
- ``limits``: what the detectors require of an engine that chunks text.
- ``lazy``: ``LazyPattern``, a regular expression compiled on first use.
"""

from .catalogue import CLASS_BY_CODE, FINDING_CLASSES, finding_class
from .limits import MAX_CHUNK_CHARS, MAX_MATCH_CHARS
from .profiles import DEFAULT, LEGACY, PROFILES, Profile

__all__ = [
    "CLASS_BY_CODE",
    "DEFAULT",
    "FINDING_CLASSES",
    "LEGACY",
    "MAX_CHUNK_CHARS",
    "MAX_MATCH_CHARS",
    "PROFILES",
    "Profile",
    "finding_class",
]
