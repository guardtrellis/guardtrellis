"""docs/security-model.md (WS2.7) cannot drift from the specs it repeats. Its tables are the
specs' rows, in their order, each once: the decision table's gap rows, the host-capabilities
channel table, and each host's "If the hook fails" column. Its quotations are the hook
command spec's words. The policy actions, scan error codes and limits its text names are
the decision table's and the code's. Each check fails on a planted difference, duplicates
included. SECURITY.md and SUPPORT.md name the supported series and link only to files that
exist."""

from __future__ import annotations

import json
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


def _normal(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def table_rows(text: str) -> list[tuple[str, ...]]:
    """Every row of every Markdown table in ``text``, in order, header rows included,
    separators not; whitespace inside a cell is normalised."""
    rows = []
    for line in text.splitlines():
        if not line.startswith("|") or set(line) <= set("|- "):
            continue
        rows.append(tuple(_normal(cell) for cell in _cells(line)))
    return rows


def gap_rows(decision_table: str) -> list[tuple[str, ...]]:
    return table_rows(_section(decision_table, "## What the table leaves unprotected"))


def channel_rows(capabilities: str) -> list[tuple[str, ...]]:
    return table_rows(_section(capabilities, "## What follows for the arms"))


def failure_rows(capabilities: str) -> list[tuple[str, ...]]:
    """(host, event, if the hook fails) for every event row of every host's table."""
    rows: list[tuple[str, ...]] = [("Host", "Event", "If the hook fails")]
    for section in re.split(r"^## ", capabilities, flags=re.M)[1:]:
        host = section.splitlines()[0].split(" (")[0]
        table = table_rows(section)
        if not table or table[0][0] != "Event":
            continue
        column = table[0].index("If the hook fails")
        rows += [(host, row[0], row[column]) for row in table[1:]]
    return rows


def differences(want: list, have: list) -> list[str]:
    """Empty when ``have`` is exactly ``want``: the same rows, in the same order, each once."""
    if have == want:
        return []
    found = [f"{have.count(row)}x {row}" for row in want if have.count(row) != 1]
    found += [f"extra {row}" for row in have if row not in want]
    return found or ["the rows are in another order"]


def page_gaps(page: str) -> list[tuple[str, ...]]:
    return table_rows(_section(page, "## What it does not protect"))


def page_channels(page: str) -> list[tuple[str, ...]]:
    return table_rows(_section(page, "## What it protects"))


def page_failures(page: str) -> list[tuple[str, ...]]:
    return table_rows(_section(page, "### When a hook cannot run"))


def page_scan_error_codes(page: str) -> list[str]:
    listed = _section(page, "### Scan error codes").split("Two more classes", 1)[0]
    return [code for code in re.findall(r"`([a-z_]+)`", listed) if code != "scan_error"]


@pytest.fixture(scope="module")
def page() -> str:
    return PAGE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def decision_table() -> str:
    return (SPEC / "decision-table.md").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def capabilities() -> str:
    return (SPEC / "host-capabilities.md").read_text(encoding="utf-8")


# --- tables -------------------------------------------------------------------------------------


def test_the_gap_table_parses(decision_table):
    rows = gap_rows(decision_table)
    assert rows[0] == ("Host", "Gap", "Because") and len(rows) >= 13
    hosts = {row[0] for row in rows[1:]}
    assert hosts >= {"Claude Code", "Codex", "Copilot", "Cursor", "All hosts"}
    assert any("git repository" in row[1] for row in rows)  # the git-revert row


def test_the_page_carries_every_gap_row_once_in_order(page, decision_table):
    assert differences(gap_rows(decision_table), page_gaps(page)) == []


DUPLICATE = "| Cursor | A secret in a failed tool's error text reaches the model | `postToolUseFailure` cannot change the error |\n"


@pytest.mark.parametrize(
    "plant",
    [
        lambda t: t.replace(
            "| Codex | Hosted tools, direct MCP app calls", "| Codex | Hosted tools"
        ),
        lambda t: t.replace(DUPLICATE, DUPLICATE + DUPLICATE),
        lambda t: re.sub(r"^\| All hosts \| Text inside images.*\n", "", t, flags=re.M),
    ],
    ids=["changed", "duplicated", "missing"],
)
def test_a_gap_row_changed_duplicated_or_missing_on_the_page_is_caught(page, decision_table, plant):
    planted = plant(page)
    assert planted != page
    assert differences(gap_rows(decision_table), page_gaps(planted))


def test_a_gap_added_to_the_decision_table_is_caught(page, decision_table):
    row = "| Cursor | A new gap | A new reason |\n"
    marker = "| All hosts | Text inside images"
    planted = decision_table.replace(marker, row + marker)
    assert differences(gap_rows(planted), page_gaps(page)) == [
        "0x ('Cursor', 'A new gap', 'A new reason')"
    ]


def test_the_page_carries_the_host_capabilities_channel_table(page, capabilities):
    rows = channel_rows(capabilities)
    assert rows[0] == ("Channel", "Claude Code", "Codex", "Copilot", "Cursor")
    assert differences(rows, page_channels(page)) == []


def test_a_changed_capability_is_caught(page, capabilities):
    planted = capabilities.replace(
        "| Tool error text | Not protected (warn only) | Not hooked |",
        "| Tool error text | Not protected (warn only) | Block |",
    )
    assert differences(channel_rows(planted), page_channels(page))


def test_the_page_carries_every_hosts_hook_failure_column(page, capabilities):
    rows = failure_rows(capabilities)
    hosts = {row[0] for row in rows[1:]}
    assert len(rows) >= 19 and hosts == {"Claude Code", "Codex", "GitHub Copilot", "Cursor"}
    assert differences(rows, page_failures(page)) == []
    planted = page.replace(
        "| GitHub Copilot | `postToolUse` | Proceeds |",
        "| GitHub Copilot | `postToolUse` | Blocks |",
    )
    assert planted != page and differences(rows, page_failures(planted))


# --- quotations ---------------------------------------------------------------------------------


def _quotes(page: str) -> list[str]:
    quotes, current = [], []
    for line in [*page.splitlines(), ""]:
        if line.startswith(">"):
            current.append(line[1:].strip())
        elif current:
            quotes.append(" ".join(current))
            current = []
    return quotes


def _spec_text() -> str:
    text = "\n".join(path.read_text(encoding="utf-8") for path in sorted(SPEC.glob("*.md")))
    return _normal(re.sub(r"^\s*[-*] ", "", text, flags=re.M))


def test_every_quotation_is_the_specs_own_words(page):
    quotes = _quotes(page)
    assert len(quotes) >= 3
    spec = _spec_text()
    for quote in quotes:
        assert _normal(quote) in spec, quote[:80]
    starts = [quote.split("**")[1] for quote in quotes if quote.startswith("**")]
    assert {"Self-protection is best effort, precision first.", "Audit record."} <= set(starts)
    assert any(quote.startswith("A host plugin counts as a GuardTrellis route") for quote in quotes)


def test_a_quotation_that_drifts_from_the_spec_is_caught(page):
    planted = page.replace("words built at run time,", "words built at run time (sometimes),")
    assert planted != page
    spec = _spec_text()
    assert any(_normal(q) not in spec for q in _quotes(planted))


# --- facts the text states, held to their sources -------------------------------------------------

BLOCKING = ("agent-default", "secrets", "privacy")
OUT = ("prompt", "file_read_content", "tool_args")
BACK = ("tool_output", "tool_error")
# (words on the page, [(policy, event kind, class, the action the decision table gives)])
POLICY_FACTS = [
    (
        "`agent-default`, blocks secrets in prompts, file reads and tool arguments and masks "
        "them in tool output and error text",
        [("agent-default", k, "secret", "block") for k in OUT]
        + [("agent-default", k, "secret", "redact") for k in BACK],
    ),
    (
        "warns on weaker evidence (such as JWTs and keyword-anchored assignments) going out "
        "and masks it coming back, and warns on personal data in prompts",
        [("agent-default", k, "secret_weak", "warn") for k in OUT]
        + [("agent-default", k, "secret_weak", "redact") for k in BACK]
        + [("agent-default", "prompt", "pii", "warn")],
    ),
    (
        "`privacy` also blocks personal data in prompts, file reads and tool arguments and "
        "masks it in tool output and error text",
        [("privacy", k, "pii", "block") for k in OUT] + [("privacy", k, "pii", "redact") for k in BACK],
    ),
    (
        "under the blocking policies, blocked in prompts, file reads and tool arguments, and "
        "masked in tool output and error text",
        [(p, k, "over_cap", "block") for p in BLOCKING for k in OUT]
        + [(p, k, "over_cap", "redact") for p in BLOCKING for k in BACK],
    ),
    (
        "a decoding pass ran out of budget, so something may have been missed; a warning",
        [(p, k, "coverage_partial", "warn") for p in BLOCKING for k in (*OUT, *BACK)],
    ),
    (
        "only warn under `agent-default` in prompts, file reads and tool arguments",
        [("agent-default", k, "secret_weak", "warn") for k in OUT],
    ),
]


@pytest.mark.parametrize("words,facts", POLICY_FACTS, ids=lambda v: str(v)[:30])
def test_what_the_page_says_a_policy_does_is_what_the_decision_table_does(page, words, facts):
    assert _normal(words) in _normal(page), words
    policies = json.loads((SPEC / "decision-table.json").read_text())["policies"]
    for policy, kind, cls, action in facts:
        assert policies[policy][kind][cls] == action, (policy, kind, cls)


def test_audit_never_blocks(page):
    policies = json.loads((SPEC / "decision-table.json").read_text())["policies"]
    actions = {a for kinds in policies["audit"].values() for a in kinds.values()}
    assert actions <= {"warn", "log", "allow"}
    assert "`audit` never blocks" in page


def test_the_page_lists_exactly_the_sdks_scan_error_codes_once(page):
    catalogue = needs("guardtrellis.detectors.catalogue")
    listed = page_scan_error_codes(page)
    assert sorted(listed) == sorted(catalogue.SCAN_ERROR_CODES)
    assert len(listed) == len(set(listed))
    planted = page.replace("`scanner_timeout`, ", "")
    missing = set(catalogue.SCAN_ERROR_CODES) - set(page_scan_error_codes(planted))
    assert missing == {"scanner_timeout"}


def test_the_incomplete_classes_named_are_the_decision_tables(page):
    classes = json.loads((SPEC / "decision-table.json").read_text())["finding_classes"]
    tail = _section(page, "### Scan error codes").split("Two more classes", 1)[1]
    named = set(re.findall(r"`([a-z_]+)`", tail))
    assert named == {"coverage_partial", "over_cap"} and named <= set(classes)


def test_the_limits_match_their_sources(page):
    thresholds = tomllib.loads((ROOT / "gates" / "thresholds.toml").read_text())["latency"]
    p95 = thresholds["p95_ms"]
    assert p95["linux"] == p95["macos"]
    text = _normal(page)
    budget = f"within {p95['linux']} ms (p95) on Linux and macOS and {p95['windows']} ms on Windows"
    assert budget in text
    assert f"a {thresholds['event_bytes'] // 1024} KB event" in text
    hook = needs("guardtrellis.cli.hook")
    events = needs("guardtrellis.hooks._json")
    assert f"after {hook.DEADLINE_SECONDS:g} seconds" in text
    assert f"an event over {hook.MAX_EVENT_BYTES // (1024 * 1024)} MiB" in text
    assert f"more than {events.MAX_DEPTH} levels deep" in text
    encoded = needs("guardtrellis._secret_formats")
    assert encoded.MAX_DECODED_BYTES == 1_000_000  # the page says 1 MB
    assert f"at most {encoded.MAX_ENCODED_CANDIDATES} encoded runs, or 1 MB of decoded text" in text
    script = (ROOT / "packaging" / "binary" / "build-manylinux.sh").read_text()
    floor = re.search(r"--max-glibc (\d+\.\d+)", script).group(1)
    assert f"glibc {floor} at most" in text


def test_the_minimum_host_versions_are_installs(page):
    hostconfig = needs("guardtrellis.cli._hostconfig")
    for host, version in hostconfig.MIN_VERSIONS.items():
        parts = list(version)
        while len(parts) > 2 and parts[-1] == 0:
            parts.pop()  # 0.173.0 reads 0.173
        dotted = ".".join(map(str, parts))
        assert f"Before {dotted}" in page, (host, dotted)


def test_what_the_page_says_guardtrellis_keeps_follows_privacy_md(page):
    privacy = (ROOT / "docs" / "privacy.md").read_text(encoding="utf-8")
    kept = _section(page, "## Data handling")
    for item in ("audit log", "install receipts", "installs", "install-receipt.json"):
        assert item in privacy.lower() or item in privacy, item
        assert item.lower() in kept.lower(), item
    for item in (".self-install.lock", "bin/guardtrellis", "`.cursorignore`"):
        assert item in kept, item


def test_the_page_covers_what_the_brief_asks(page):
    for heading in (
        "## What it protects",
        "## What it does not protect",
        "## Trust boundaries and assumptions",
        "## How it fails",
        "### When a hook cannot run",
        "### Scan error codes",
        "## Self-protection",
        "## Data handling",
        "## Supply chain",
        "## Reporting a vulnerability",
    ):
        assert re.search(rf"^{re.escape(heading)}$", page, re.M), heading
    for phrase in (
        "Local only",
        "The agent is not trusted",
        "You and your machine are trusted",
        "What an agent with shell access can still do",
        "best effort, precision first",
        "`disableAllHooks`",
        "`claude --bare`",
        "`guardtrellis doctor`",
        "Managed settings",
        "codes and counts",
        "fingerprint salt",
        "Build manifest",
        "SHA256SUMS",
        "trusted_root.jsonl",
        "Attestation",
        "signing",
        "stable path",
    ):
        assert phrase.lower() in page.lower(), phrase


# --- SECURITY.md, SUPPORT.md and links ----------------------------------------------------------


def _links(path: Path) -> list[str]:
    return re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "path",
    [PAGE, ROOT / "SECURITY.md", ROOT / "SUPPORT.md", ROOT / "sdk" / "SECURITY.md"],
    ids=lambda p: p.relative_to(ROOT).as_posix(),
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


def test_the_sdks_policy_defers_to_the_repositorys():
    text = (ROOT / "sdk" / "SECURITY.md").read_text(encoding="utf-8")
    assert "github.com/guardtrellis/guardtrellis/blob/main/SECURITY.md" in text
    assert "0.1.x" not in text
