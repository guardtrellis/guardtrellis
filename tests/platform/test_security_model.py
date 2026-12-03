"""docs/security-model.md (WS2.7) cannot drift from the specs it repeats: the decision
table's gap rows, the host-capabilities channel table, the SDK's scan error codes, the
latency budget and the hook deadline. Each check fails on a planted difference. SECURITY.md
and SUPPORT.md name the supported series and link only to files that exist."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest
from release_fakes import needs

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "security-model.md"
SPEC = ROOT / "docs" / "spec"


def _section(text: str, heading: str) -> str:
    """The body of the section that starts with ``heading`` (any level), up to the next
    heading of the same or a higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index(heading + "\n") + len(heading) + 1
    stop = re.compile(rf"^#{{1,{level}}} ", re.M).search(text, start)
    return text[start : stop.start() if stop else len(text)]


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def table_rows(text: str) -> list[tuple[str, ...]]:
    """Every row of every Markdown table in ``text``, header rows included, separators not;
    whitespace inside a cell is normalised."""
    rows = []
    for line in text.splitlines():
        if not line.startswith("|") or set(line) <= set("|- "):
            continue
        rows.append(tuple(re.sub(r"\s+", " ", cell) for cell in _cells(line)))
    return rows


def gap_rows(decision_table: str) -> list[tuple[str, ...]]:
    return table_rows(_section(decision_table, "## What the table leaves unprotected"))


def channel_rows(capabilities: str) -> list[tuple[str, ...]]:
    return table_rows(_section(capabilities, "## What follows for the arms"))


def gap_differences(page: str, decision_table: str) -> tuple[list, list]:
    """(rows the page is missing, rows the page has that the decision table does not)."""
    wanted = gap_rows(decision_table)
    have = table_rows(_section(page, "## What it does not protect"))
    return [r for r in wanted if r not in have], [r for r in have if r not in wanted]


def channel_differences(page: str, capabilities: str) -> tuple[list, list]:
    wanted = channel_rows(capabilities)
    have = table_rows(_section(page, "## What it protects"))
    return [r for r in wanted if r not in have], [r for r in have if r not in wanted]


def page_scan_error_codes(page: str) -> set[str]:
    listed = _section(page, "### Scan error codes").split("Two more classes", 1)[0]
    return set(re.findall(r"`([a-z_]+)`", listed)) - {"scan_error"}


@pytest.fixture(scope="module")
def page() -> str:
    return PAGE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def decision_table() -> str:
    return (SPEC / "decision-table.md").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def capabilities() -> str:
    return (SPEC / "host-capabilities.md").read_text(encoding="utf-8")


# --- the gaps -----------------------------------------------------------------------------------


def test_the_gap_table_parses(decision_table):
    rows = gap_rows(decision_table)
    assert rows[0] == ("Host", "Gap", "Because") and len(rows) >= 13
    assert {row[0] for row in rows[1:]} >= {
        "Claude Code",
        "Codex",
        "Copilot",
        "Cursor",
        "All hosts",
    }


def test_the_page_carries_every_gap_row_word_for_word_and_no_other(page, decision_table):
    assert gap_differences(page, decision_table) == ([], [])


def test_a_gap_missing_from_the_page_is_caught(page, decision_table):
    planted = page.replace(
        "| Copilot | Prompts are not checked |", "| Copilot | Prompts are checked |"
    )
    missing, extra = gap_differences(planted, decision_table)
    assert missing == [
        (
            "Copilot",
            "Prompts are not checked",
            "Config-file hooks' output on `userPromptSubmitted` is dropped",
        )
    ]
    assert extra == [
        (
            "Copilot",
            "Prompts are checked",
            "Config-file hooks' output on `userPromptSubmitted` is dropped",
        )
    ]


def test_a_gap_added_to_the_decision_table_is_caught(page, decision_table):
    row = "| Cursor | A new gap | A new reason |\n"
    marker = "| All hosts | Text inside images"
    planted = decision_table.replace(marker, row + marker)
    assert gap_differences(page, planted) == ([("Cursor", "A new gap", "A new reason")], [])


# --- what is protected, per host ----------------------------------------------------------------


def test_the_page_carries_the_host_capabilities_channel_table(page, capabilities):
    rows = channel_rows(capabilities)
    assert rows[0] == ("Channel", "Claude Code", "Codex", "Copilot", "Cursor")
    assert channel_differences(page, capabilities) == ([], [])


def test_a_changed_capability_is_caught(page, capabilities):
    planted = capabilities.replace(
        "| Prompt | Block | Block | Not protected | Block |",
        "| Prompt | Block | Block | Block | Block |",
    )
    missing, extra = channel_differences(page, planted)
    assert missing == [("Prompt", "Block", "Block", "Block", "Block")]
    assert extra == [("Prompt", "Block", "Block", "Not protected", "Block")]


# --- how it fails -------------------------------------------------------------------------------


def test_the_page_lists_exactly_the_sdks_scan_error_codes(page):
    catalogue = needs("guardtrellis.detectors.catalogue")

    assert page_scan_error_codes(page) == set(catalogue.SCAN_ERROR_CODES)
    planted = page.replace("`scanner_timeout`, ", "")
    assert set(catalogue.SCAN_ERROR_CODES) - page_scan_error_codes(planted) == {"scanner_timeout"}


def test_the_incomplete_classes_named_are_the_decision_tables(page):
    import json

    classes = json.loads((SPEC / "decision-table.json").read_text())["finding_classes"]
    tail = _section(page, "### Scan error codes").split("Two more classes", 1)[1]
    assert set(re.findall(r"`([a-z_]+)`", tail)) == {"coverage_partial", "over_cap"} <= set(classes)


def test_the_latency_budget_and_deadline_match_their_sources(page):
    thresholds = tomllib.loads((ROOT / "gates" / "thresholds.toml").read_text())["latency"]
    p95 = thresholds["p95_ms"]
    assert p95["linux"] == p95["macos"]
    text = re.sub(r"\s+", " ", page)
    assert (
        f"within {p95['linux']} ms (p95) on Linux and macOS and {p95['windows']} ms on Windows"
        in text
    )
    assert f"a {thresholds['event_bytes'] // 1024} KB event" in text
    hook = needs("guardtrellis.cli.hook")

    assert f"after {hook.DEADLINE_SECONDS:g} seconds" in text
    assert f"bounds what it reads ({hook.MAX_EVENT_BYTES // (1024 * 1024)} MiB" in text


def test_the_page_covers_what_the_brief_asks():
    text = PAGE.read_text(encoding="utf-8")
    for heading in (
        "## What it protects",
        "## What it does not protect",
        "## Trust boundaries and assumptions",
        "## How it fails",
        "### Scan error codes",
        "## Self-protection",
        "## Data handling",
        "## Supply chain",
        "## Reporting a vulnerability",
    ):
        assert re.search(rf"^{re.escape(heading)}$", text, re.M), heading
    for phrase in (
        "Local only",
        "The agent is not trusted",
        "You and your machine are trusted",
        "What an agent with shell access can still do",
        "best effort, precision",
        "`guardtrellis doctor`",
        "Managed settings",
        "codes and counts",
        "Build manifest",
        "SHA256SUMS",
        "Attestation",
        "Signing",
        "stable path",
    ):
        assert phrase.lower() in text.lower(), phrase


# --- SECURITY.md, SUPPORT.md and links ----------------------------------------------------------


def _links(path: Path) -> list[str]:
    return re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "path", [PAGE, ROOT / "SECURITY.md", ROOT / "SUPPORT.md"], ids=lambda p: p.name
)
def test_relative_links_resolve(path):
    for link in _links(path):
        if re.match(r"^[a-z]+:", link) or link.startswith("#"):
            continue
        target = (path.parent / link.split("#", 1)[0]).resolve()
        assert target.exists(), f"{path.name} links to missing {link}"


def test_security_md_supports_the_current_series_and_reports_privately():
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    major, minor, _ = (ROOT / "VERSION").read_text().strip().split(".", 2)
    assert re.search(rf"^\| {major}\.{minor}\.x \| Yes", text, re.M)
    assert "https://github.com/guardtrellis/guardtrellis/security/advisories/new" in text
    assert "docs/security-model.md" in text
