"""Each arm's README covers what the brief asks (install, what is protected, the gaps word for
word from the decision table, doctor, upgrade, uninstall, troubleshooting, organisation
rollout), names every host event it hooks, and links only to files that exist."""

from __future__ import annotations

import json
import re
from pathlib import Path

import gt_arms
import pytest

ROOT = gt_arms.ROOT
ARMS = gt_arms.ARMS
SPEC = ROOT / "docs" / "spec"
HOST_NAMES = {
    "claude-code": "Claude Code",
    "codex": "Codex",
    "copilot": "Copilot",
    "cursor": "Cursor",
}
SECTIONS = (
    "## Install",
    "## What is protected",
    "## What is not protected",
    "## Doctor",
    "## Upgrade",
    "## Uninstall",
    "## Troubleshooting",
    "## Organisation rollout",
)


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def gap_rows(text: str) -> list[tuple[str, str, str]]:
    """(host, gap, because) for every row of decision-table.md's gap table."""
    section = text.split("## What the table leaves unprotected", 1)[1].split("\n## ", 1)[0]
    rows = []
    for line in section.splitlines():
        if not line.startswith("|") or set(line) <= set("|- "):
            continue
        cells = _cells(line)
        if cells[0] == "Host":
            continue
        rows.append((cells[0], cells[1], cells[2]))
    return rows


def _normal(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def missing_gaps(readme: str, host: str, decision_table: str) -> list[str]:
    """Gap rows for ``host`` (and all hosts) that ``readme`` does not carry as a table row,
    gap and reason word for word."""
    rows = {_normal(f"| {gap} | {because} |") for _, gap, because in [
        r for r in gap_rows(decision_table) if r[0] in (HOST_NAMES[host], "All hosts")
    ]}  # fmt: skip
    present = {_normal("| " + " | ".join(_cells(line)) + " |") for line in readme.splitlines()}
    return sorted(rows - present)


@pytest.fixture(scope="module")
def decision_table() -> str:
    return (SPEC / "decision-table.md").read_text(encoding="utf-8")


def test_the_gap_table_parses(decision_table):
    rows = gap_rows(decision_table)
    hosts = {host for host, _, _ in rows}
    assert hosts == {*HOST_NAMES.values(), "All hosts"} and len(rows) >= 12


@pytest.mark.parametrize("host", sorted(HOST_NAMES))
def test_readme_has_every_section(host):
    text = (ARMS / host / "README.md").read_text(encoding="utf-8")
    for heading in SECTIONS:
        assert re.search(rf"^{re.escape(heading)}\b", text, re.M), (host, heading)


@pytest.mark.parametrize("host", sorted(HOST_NAMES))
def test_readme_states_every_gap_word_for_word(host, decision_table):
    text = (ARMS / host / "README.md").read_text(encoding="utf-8")
    gaps = text.split("## What is not protected", 1)[1].split("\n## ", 1)[0]
    assert missing_gaps(gaps, host, decision_table) == []


def test_a_readme_missing_a_gap_is_caught(decision_table):
    text = (ARMS / "cursor" / "README.md").read_text(encoding="utf-8")
    planted = text.replace("| Content-only denials can fail and attachments and Tab may bypass the early path check |", "| A denied read is fine |")
    assert missing_gaps(planted, "cursor", decision_table) == [
        "| Content-only denials can fail and attachments and Tab may bypass the early path check | Only `Read` reaches the `preToolUse` path check. Cursor can ignore `beforeReadFile` denials |"
    ]


@pytest.mark.parametrize("host", sorted(HOST_NAMES))
def test_readme_names_every_event_the_host_hooks(host):
    events = json.loads((SPEC / "decision-table.json").read_text())["host_events"][host]
    text = (ARMS / host / "README.md").read_text(encoding="utf-8")
    protected = text.split("## What is protected", 1)[1].split("\n## ", 1)[0]
    for event in events:
        assert f"`{event.split(':')[0]}`" in protected, (host, event)


def _links(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    return re.findall(r"\]\(([^)\s]+)\)", text)


@pytest.mark.parametrize(
    "path",
    sorted(path for path in gt_arms.arm_files() if path.suffix == ".md"),
    ids=lambda p: p.relative_to(ARMS).as_posix(),
)
def test_relative_links_resolve(path):
    for link in _links(path):
        if re.match(r"^[a-z]+:", link) or link.startswith("#"):
            continue
        target = (path.parent / link.split("#", 1)[0]).resolve()
        assert target.exists(), f"{path.relative_to(ROOT)} links to missing {link}"


def test_arms_hold_no_finding_codes_or_python():
    """The duplication guard's arm rules, restated where an arm author looks first: arms name
    no SDK finding code and hold no Python (scripts/check_duplication.py enforces both)."""
    for path in ARMS.rglob("*"):
        if path.is_file():
            assert path.suffix not in (".py", ".pyw"), path
            if path.suffix in (".md", ".json", ".toml", ".yml"):
                assert "secret_github" not in path.read_text(encoding="utf-8"), path
