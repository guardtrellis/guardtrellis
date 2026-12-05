"""Platform-level pytest hooks for the SDK suite (added by WS1.0b)."""

from __future__ import annotations

from pathlib import Path

import pytest

_QUARANTINE = Path(__file__).with_name("quarantine.txt")


def _quarantined() -> dict[str, str]:
    entries: dict[str, str] = {}
    for raw in _QUARANTINE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        node, _, reason = line.partition("#")
        entries[node.strip()] = reason.strip() or "quarantined"
    return entries


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    quarantined = _quarantined()
    if not quarantined:
        return
    seen = set()
    for item in items:
        reason = quarantined.get(item.nodeid)
        if reason is not None:
            seen.add(item.nodeid)
            item.add_marker(pytest.mark.xfail(reason=f"quarantined: {reason}", strict=False))
    missing = sorted(set(quarantined) - seen)
    if missing:
        # Either a subset run or a stale entry; a stale entry should be removed.
        config.issue_config_time_warning(
            pytest.PytestWarning(f"quarantine.txt entries not collected in this run: {missing}"),
            stacklevel=2,
        )
