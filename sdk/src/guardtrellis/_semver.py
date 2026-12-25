"""The version as programs read it. ``guardtrellis.__version__`` is the Python form (PEP 440),
where a release candidate is ``0.3.0rc1``; editors, installers and the editor protocol take
SemVer, where the same version is ``0.3.0-rc.1``. A final version is the same in both."""

from __future__ import annotations

import re

_CANDIDATE = re.compile(r"(\d+\.\d+\.\d+)(a|b|rc)(\d+)")
_NAMES = {"a": "alpha", "b": "beta", "rc": "rc"}


def to_semver(version: str) -> str:
    match = _CANDIDATE.fullmatch(version)
    return version if match is None else f"{match[1]}-{_NAMES[match[2]]}.{match[3]}"


def current() -> str:
    from . import __version__

    return to_semver(__version__)
