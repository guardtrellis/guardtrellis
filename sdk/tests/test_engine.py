"""The engine: decision table, normalisation, chunked scanning, key blocks and the cap (WS1.2)."""

from __future__ import annotations

import random
import re
import string
import unicodedata

import pytest

from guardtrellis import (
    Action,
    Check,
    Finding,
    InvisibleScanner,
    Stage,
    engine,
    policies,
)
from guardtrellis.engine import Detector, decide, find, normalize, resolve_action
from guardtrellis.guard import MAX_FINDINGS, OVER_CAP, capped_findings_enabled
from guardtrellis.models import Decision, DecisionAction

# The code-to-class rules WS1.1's catalogue follows for codes these tests use.
CLASSES = {
    "secret_github_classic": "secret",
    "secret_private_key": "secret",
    "secret_postgresql_uri": "secret",
    "secret_aws_access_key_id": "secret_weak",
    "pii_email": "pii",
    "invisible_control": "invisible",
    "coverage_partial_encoded": "coverage_partial",
}


def classify(code: str) -> str:
    if code in CLASSES:
        return CLASSES[code]
    return (
        "secret"
        if code.startswith("secret_")
        else "pii"
        if code.startswith("pii_")
        else ("scan_error")
    )


def token() -> str:
    # Generated at run time so no credential-shaped literal is committed.
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def run(text: str, **options) -> Decision:
    """decide(), or the private small-window path when a test sets window sizes."""
    options.setdefault("classify", classify)
    if {"chunk_chars", "overlap_chars", "scan_chars"} & options.keys():
        options.setdefault("chunk_chars", engine.CHUNK_CHARS)
        options.setdefault("overlap_chars", engine.OVERLAP_CHARS)
        return engine._decide(text, **options)
    return decide(text, **options)


# --- resolve_action ----------------------------------------------------------------------


def test_no_findings_allow_and_the_most_severe_action_wins():
    assert resolve_action(policy="agent-default", kind="prompt", classes=[]) == "allow"
    both = resolve_action(policy="agent-default", kind="prompt", classes=["pii", "secret"])
    assert both == DecisionAction.BLOCK and isinstance(both, str)
    assert resolve_action(policy="audit", kind="tool_output", classes=["secret", "pii"]) == "warn"


def test_actions_degrade_to_what_the_host_event_can_do():
    cases = [
        # Codex cannot edit a tool result: redact falls back to block.
        ("codex", "PostToolUse", "secret", "block"),
        # Cursor's generic postToolUse can only warn.
        ("cursor", "postToolUse", "secret", "warn"),
        # Copilot's prompt hook can replace the prompt, not warn about it.
        ("copilot", "userPromptTransformed", "secret", "block"),
        ("copilot", "userPromptTransformed", "pii", "log"),
        # Claude Code's PostToolUseFailure only adds context.
        ("claude-code", "PostToolUseFailure", "scan_error", "warn"),
        ("claude-code", "PostToolUse", "secret", "redact"),
    ]
    for host, event, cls, expected in cases:
        got = resolve_action(policy="agent-default", host=host, event=event, classes=[cls])
        assert got == expected, (host, event, cls)


def test_classes_outside_a_row_allow_and_unknown_classes_fail_closed():
    # Content classes do not apply before a read; only path rules and scan errors do.
    assert resolve_action(policy="agent-default", kind="file_read_pre", classes=["secret"]) == (
        "allow"
    )
    assert resolve_action(policy="privacy", kind="prompt", classes=["from_2027"]) == "block"


@pytest.mark.parametrize(
    "options",
    [
        {"policy": "legacy-0.2", "kind": "prompt"},
        {"policy": "agent-default"},
        {"policy": "agent-default", "kind": "model_output"},
        {"policy": "agent-default", "host": "claude-code"},
        {"policy": "agent-default", "host": "claude-code", "event": "Stop"},
        {
            "policy": "agent-default",
            "host": "claude-code",
            "event": "PostToolUse",
            "kind": "prompt",
        },
    ],
)
def test_unresolvable_calls_raise(options):
    with pytest.raises(ValueError):
        resolve_action(classes=["secret"], **options)


# --- decide ------------------------------------------------------------------------------


def test_a_secret_blocks_a_prompt_without_echoing_it_in_metadata():
    secret = token()
    decision = run(f"deploy with {secret} please", host="claude-code", event="UserPromptSubmit")
    assert decision.action == DecisionAction.BLOCK and decision.text is None
    assert [(item.code, item.start, item.end) for item in decision.findings] == [
        ("secret_github_classic", 12, 52)
    ]
    assert decision.classes == (("secret", 1),)
    assert (decision.host, decision.event) == ("claude-code", "UserPromptSubmit")
    assert decision.masked == "deploy with [SECRET] please"
    assert secret not in repr(decision) and secret not in str(decision.diagnostics())
    assert decision.diagnostics()["codes"] == {"secret_github_classic": 1}


def test_tool_output_is_redacted_and_codex_carries_the_redaction_as_a_block():
    secret = token()
    text = f"result: {secret} for dev@example.org"
    claude = run(text, host="claude-code", event="PostToolUse")
    assert claude.action == DecisionAction.REDACT
    assert claude.text == claude.masked == "result: [SECRET] for dev@example.org"
    codex = run(text, host="codex", event="PostToolUse")
    assert codex.action == DecisionAction.BLOCK and codex.wanted == DecisionAction.REDACT
    assert codex.text is None and codex.masked == claude.masked


def test_privacy_redacts_pii_coming_back_and_blocks_it_going_out():
    text = "contact dev@example.org now"
    out = run(text, policy="privacy", kind="tool_output")
    assert out.action == DecisionAction.REDACT and out.text == "contact [PII] now"
    prompt = run(text, policy="privacy", kind="prompt")
    assert prompt.action == DecisionAction.BLOCK and prompt.text is None


def test_pii_that_a_policy_allows_is_not_scanned_or_listed():
    text = " ".join(f"user{index}@example.org" for index in range(MAX_FINDINGS + 10))
    decision = run(text, kind="file_read_content")
    assert decision.action == DecisionAction.ALLOW and decision.findings == ()
    assert decision.text == text


def test_invisible_characters_are_removed_when_redacted():
    text = "ok\u200bay\u202e"
    decision = run(text, kind="tool_output")
    assert decision.action == DecisionAction.REDACT and decision.text == "okay"
    assert run(text, policy="secrets", kind="tool_output").action == DecisionAction.ALLOW


def test_a_failing_detector_is_a_scan_error_and_fails_closed():
    class Broken:
        name = "broken"

        def scan(self, text: str, *, stage: Stage) -> Check:
            raise RuntimeError("detector bug")

    detectors = [Detector("broken", frozenset({"secret"}), Broken)]
    decision = run("anything", kind="prompt", detectors=detectors)
    assert decision.action == DecisionAction.BLOCK
    assert decision.classes == (("scan_error", 1),)
    assert [item.code for item in decision.findings] == ["scanner_error"]
    assert decision.masked is None
    assert run("anything", policy="audit", kind="prompt", detectors=detectors).action == "warn"


class Returns:
    """A custom detector that returns one fixed Check."""

    name = "fixed"
    check = Check()

    def scan(self, text: str, *, stage: Stage) -> Check:
        return self.check


def returning(check: Check) -> list[Detector]:
    scanner = type("Fixed", (Returns,), {"check": check})
    return [Detector("fixed", frozenset({"secret"}), scanner)]


@pytest.mark.parametrize(
    "check",
    [
        Check(Action.ERROR),
        Check(Action.BLOCK),
        Check(Action.WARN),
        Check(Action.REDACT),
        Check(Action.ALLOW, (Finding("secret_github_classic", 0, 1),)),
    ],
    ids=["error", "block", "warn", "redact", "allow-with-findings"],
)
def test_a_detector_answer_without_a_reason_is_a_scan_error(check):
    for host, event in (("claude-code", "UserPromptSubmit"), ("claude-code", "PostToolUse")):
        decision = run("hello", host=host, event=event, detectors=returning(check))
        assert decision.action == DecisionAction.BLOCK, (host, event)
        assert decision.findings == (Finding("scanner_error"),)
        assert decision.classes == (("scan_error", 1),) and decision.masked is None


SECRET_CODE = "hunter2 is the password"


@pytest.mark.parametrize(
    "code",
    [SECRET_CODE, "Hunter2", "hunter2", "secret_" + "x" * 80, "x" * 65, ""],
    ids=["spaces", "upper", "unknown", "too-long", "too-long-bare", "empty"],
)
def test_malformed_and_unknown_codes_are_scan_errors_and_never_echoed(code):
    check = Check(Action.BLOCK, (Finding(code, 0, 3),))
    decision = run("abcdef", kind="tool_output", detectors=returning(check))
    assert decision.action == DecisionAction.BLOCK
    assert {item.code for item in decision.findings} == {"scanner_error"}
    assert dict(decision.classes) == {"scan_error": 1}
    shown = repr(decision) + str(decision) + repr(decision.diagnostics())
    found = engine.find("abcdef", returning(check))
    shown += repr(found) + repr(decision.counts())
    if code:
        assert code not in shown and "hunter2" not in shown.lower()


def test_raw_and_normalized_scans_keep_the_requested_stage():
    calls = []

    class Recording(Returns):
        def scan(self, text: str, *, stage: Stage) -> Check:
            calls.append((text, stage))
            return Check()

    detector = Detector("recording", frozenset({"secret"}), Recording)
    text = "a\u200bb"
    assert not find(text, [detector], stage=Stage.RETRIEVAL).hits
    assert calls == [(text, Stage.RETRIEVAL), ("ab", Stage.RETRIEVAL)]


def test_scanner_limit_errors_are_scan_errors():
    text = "postgresql://x " * 300
    decision = run(text, kind="tool_output")
    assert decision.action == DecisionAction.BLOCK
    assert decision.findings == (Finding("connection_string_limit_exceeded"),)


def test_findings_with_bad_spans_are_scanner_errors():
    class OutOfRange:
        name = "bad"

        def scan(self, text: str, *, stage: Stage) -> Check:
            return Check(Action.BLOCK, (Finding("secret_x", 0, len(text) + 5),))

    detectors = [Detector("bad", frozenset({"secret"}), OutOfRange)]
    decision = run("abc", kind="prompt", detectors=detectors)
    assert [item.code for item in decision.findings] == ["scanner_error"]


def test_position_free_findings_such_as_coverage_partial_are_kept():
    class Partial:
        name = "partial"

        def scan(self, text: str, *, stage: Stage) -> Check:
            return Check(Action.WARN, (Finding("coverage_partial_encoded"),))

    detectors = [Detector("partial", frozenset({"secret"}), Partial)]
    decision = run("x" * 50, kind="prompt", detectors=detectors, chunk_chars=20, overlap_chars=8)
    assert decision.action == DecisionAction.WARN
    assert decision.findings == (Finding("coverage_partial_encoded"),)
    assert decision.masked == "x" * 50


def test_path_rules_before_a_read_are_refused_rather_than_allowed():
    # The table decides file_read_pre only by sensitive_path and scan_error, which no
    # content detector reports, so decide() must not answer allow for a .env read.
    for options in ({"host": "claude-code", "event": "PreToolUse:Read"}, {"kind": "file_read_pre"}):
        with pytest.raises(ValueError):
            run(token(), **options)
    assert (
        resolve_action(
            policy="agent-default",
            host="claude-code",
            event="PreToolUse:Read",
            classes=["sensitive_path"],
        )
        == "block"
    )


def test_classes_the_table_does_not_know_and_classifier_failures_are_scan_errors():
    def broken(code: str) -> str:
        raise KeyError(code)

    for classifier in (lambda code: "from_2027", broken):
        decision = decide(token(), kind="tool_output", classify=classifier)
        assert decision.action == DecisionAction.BLOCK
        assert decision.classes == (("scan_error", 1),) and decision.masked is None


def test_default_classifier_uses_the_catalogue():
    from guardtrellis.detectors import catalogue

    classifier = engine._default_classifier()
    assert classifier is catalogue.finding_class
    assert classifier("secret_github_classic") in ("secret", "secret_weak")
    assert classifier("pii_email") == "pii"
    assert classifier("invisible_control") == "invisible"
    assert classifier("a_code_from_2027") == "scan_error"


# --- normalisation -----------------------------------------------------------------------


@pytest.mark.parametrize(("char", "width"), [("\uff21", 1), ("\ufb01", 2), ("\u33c2", 4)])
@pytest.mark.parametrize("count", [1, 7, 50])
def test_normalize_never_claims_text_its_view_does_not_hold(char, width, count):
    """The consumed index alone decides what was read. It may fall short (that only blocks
    more), but it must never cover a character whose folding is not wholly in the view."""
    text = ("x" + char) * count + "tail"
    full = unicodedata.normalize("NFKC", text)
    for limit in sorted({0, 1, width, len(full) // 2, len(full) - 1, len(full), len(full) + 1}):
        view, consumed = engine._normalize(text, limit)
        assert 0 <= consumed <= len(text)
        held = unicodedata.normalize("NFKC", text[:consumed])
        assert view is not None
        assert view.text.startswith(held), (limit, consumed)
        if limit >= len(full):
            assert consumed == len(text)
        else:
            # Short of the whole text, it still reads up to the budget, less one expansion.
            assert len(held) >= limit - (width + 1), (limit, consumed)


def fullwidth(text: str) -> str:
    return "".join(chr(ord(char) + 0xFEE0) if "!" <= char <= "~" else char for char in text)


def test_plain_text_needs_no_view():
    assert normalize("plain ascii\ttext\r\n") is None
    assert normalize("こんにちは 😀") is None


def test_the_view_folds_and_strips_and_maps_back():
    text = "a\u200bb\ufb01c\uff24\u00a0e"
    view = normalize(text)
    assert view is not None and view.text == "abficD e"
    assert [view.position(index) for index in range(len(view.text))] == [0, 2, 3, 3, 4, 5, 6, 7]
    assert view.span(1, 4) == (2, 4)
    with pytest.raises(ValueError):
        view.span(3, 3)


def test_disguised_tokens_are_found_with_original_spans():
    secret = token()
    split = secret[:9] + "\u200b\u2060" + secret[9:30] + "\ufeff" + secret[30:]
    for disguised in (split, fullwidth(secret)):
        text = f"key: {disguised} end"
        decision = run(text, kind="tool_output")
        hits = [item for item in decision.findings if item.code == "secret_github_classic"]
        assert [(item.start, item.end) for item in hits] == [(5, 5 + len(disguised))]
        assert decision.text == "key: [SECRET] end"


def test_only_characters_that_fold_to_ascii_are_folded():
    # Every detector pattern is ASCII, so folding to anything else helps none of them.
    for text in (chr(0xFDFA) * 50, "x" + chr(0x1E9B) + "y", "a" + chr(0x3001) + chr(0x3002)):
        assert normalize(text) is None, [hex(ord(char)) for char in text]
    mixed = chr(0xFDFA) + chr(0xFF21) + chr(0x3392)  # ARABIC LIGATURE, FULLWIDTH A, MHz
    view = normalize(mixed)
    assert view is not None and view.text == chr(0xFDFA) + "AMHz"
    assert [view.position(index) for index in range(len(view.text))] == [0, 1, 2, 2, 2]


def test_every_character_that_folds_to_ascii_is_in_the_fold_set():
    missing = []
    for point in range(0x80, 0x110000):
        if 0xD800 <= point <= 0xDFFF:
            continue
        folded = unicodedata.normalize("NFKC", chr(point))
        if folded != chr(point) and folded and folded.isascii():
            if not engine._FOLD.match(chr(point)):
                missing.append(hex(point))
    assert not missing


def test_the_view_grows_at_most_four_times_and_maps_every_character():
    widest = chr(0x33C2)  # SQUARE AM: NFKC "a.m."
    assert unicodedata.normalize("NFKC", widest) == "a.m."
    text = "x" + widest * 1_000 + chr(0xFF21) * 1_000 + "y"
    view = normalize(text)
    assert view is not None and len(view.text) == 2 + 4_000 + 1_000
    assert view.span(0, len(view.text)) == (0, len(text))


UNREAD = "scan_budget_exceeded"


def content_events() -> list[policies.HostEvent]:
    return [item for item in policies.host_events() if item.kind != "file_read_pre"]


def assert_fails_closed(decision: Decision, host: str, event: str) -> None:
    """Only the unread tail was found: the table's scan_error action for this event,
    never allow, nothing masked to deliver, and no text at all where it blocks."""
    fitted = resolve_action(policy="agent-default", host=host, event=event, classes=["scan_error"])
    assert decision.action == fitted != DecisionAction.ALLOW, (host, event)
    assert dict(decision.classes) == {"scan_error": 1}
    assert decision.masked is None
    if decision.action == DecisionAction.BLOCK:
        assert decision.text is None


def test_a_token_past_the_budget_fails_closed_on_every_host_event():
    secret = token()
    text = "lorem ipsum " * 87_500 + secret
    assert len(text) == 1_050_040 > engine.MAX_SCAN_CHARS
    for item in content_events():
        decision = decide(text, host=item.host, event=item.event, classify=classify)
        assert_fails_closed(decision, item.host, item.event)
        tail = engine.MAX_SCAN_CHARS - engine.OVERLAP_CHARS
        assert decision.findings == (Finding(UNREAD, tail, len(text)),)


def test_a_view_that_outgrows_the_budget_fails_closed_on_every_host_event():
    # Every U+33C2 folds to four characters, so the view reaches the budget a quarter of
    # the way in; the fullwidth token can only be found in the view.
    secret = token()
    text = chr(0x33C2) * 300_000 + " " + fullwidth(secret)
    read = engine.MAX_SCAN_CHARS // 4
    for item in content_events():
        decision = decide(text, host=item.host, event=item.event, classify=classify)
        assert_fails_closed(decision, item.host, item.event)
        assert decision.findings == (Finding(UNREAD, read - engine.OVERLAP_CHARS, len(text)),)


def test_the_budget_counts_what_is_scanned_and_cuts_between_characters():
    text = "ok " + chr(0x3392) * 100  # each folds to "MHz": the view is three times longer
    found = engine._find(
        text, engine.default_detectors(), chunk_chars=200, overlap_chars=20, scan_chars=150
    )
    # 150 view characters hold "ok " and 49 whole expansions: 52 original characters.
    assert [hit.finding for hit in found.hits] == [Finding(UNREAD, 52 - 20, len(text))]
    assert found.hits[0].detector == "engine" and found.hits[0].failed is True


def test_a_token_straddling_the_budget_edge_lies_in_the_unread_part():
    secret = token()
    for offset in range(300, 420):
        text = "x " * 150 + "y" * (offset - 300) + " " + secret + " " + "z " * 40
        start = text.index(secret)
        decision = run(text, kind="tool_output", chunk_chars=200, overlap_chars=80, scan_chars=400)
        unread = [item for item in decision.findings if item.code == UNREAD]
        found = [item for item in decision.findings if item.code == "secret_github_classic"]
        # Found whole when the budget reads it, otherwise inside the unread part.
        assert len(unread) == 1, offset
        exact = [Finding("secret_github_classic", start, start + 40)]
        assert found == exact or (not found and unread[0].start <= start), offset
        assert decision.action == DecisionAction.BLOCK and decision.text is None


def test_within_the_budget_nothing_is_unread():
    secret = token()
    text = secret + " " + "lorem ipsum " * 30
    decision = run(text, kind="prompt", chunk_chars=200, overlap_chars=80, scan_chars=len(text))
    assert [item.code for item in decision.findings] == ["secret_github_classic"]
    audit = run(
        text * 3,
        policy="audit",
        kind="prompt",
        chunk_chars=200,
        overlap_chars=80,
        scan_chars=len(text),
    )
    assert audit.action == DecisionAction.WARN and UNREAD in audit.counts()


def test_invisible_set_covers_every_control_and_format_character():
    missing = [
        hex(point)
        for point in range(0x110000)
        if chr(point) not in "\t\n\r"
        and unicodedata.category(chr(point)) in ("Cc", "Cf")
        and not engine._INVISIBLE.match(chr(point))
    ]
    assert not missing


# --- chunks ------------------------------------------------------------------------------


def test_windows_tile_the_text_and_overlap_by_exactly_the_overlap():
    for size in (1, 99, 100, 101, 250, 1_000):
        windows = engine._windows(size, 100, 40)
        assert windows[0][0] == 0 and windows[-1][1] == size and windows[-1][2] is None
        for (start, end, upcoming), (following, _, _) in zip(windows, windows[1:], strict=False):
            assert upcoming == following == start + 60 and end - following == 40


def test_window_sizes_cannot_be_chosen_through_public_arguments():
    # Issue #5: the overlap is at least 16,400. Small windows exist only for tests,
    # through the private engine._decide and engine._find.
    assert engine.OVERLAP_CHARS >= 16_400
    assert engine.CHUNK_CHARS >= 2 * engine.OVERLAP_CHARS
    for small in ({"overlap_chars": 40}, {"chunk_chars": 100}, {"overlap_chars": 10}):
        with pytest.raises(TypeError):
            decide(token(), kind="prompt", **small)  # type: ignore[call-arg]
        with pytest.raises(TypeError):
            find(token(), engine.default_detectors(), **small)  # type: ignore[call-arg]


def test_the_private_test_path_still_checks_sizes():
    for chunk, overlap in ((1, 0), (100_001, 16_400), (100, 100), (100, 0), (100.0, 10)):
        with pytest.raises(ValueError):
            engine._find("x", (), chunk_chars=chunk, overlap_chars=overlap)  # type: ignore[arg-type]


def test_a_large_text_is_scanned_in_full():
    secret = token()
    text = ("lorem ipsum " * 40_000) + secret + (" dolor" * 1_000)
    decision = run(text, kind="prompt")
    assert len(text) > 3 * engine.CHUNK_CHARS
    assert [(item.start, item.end) for item in decision.findings] == [(480_000, 480_040)]


def test_a_secret_cut_by_a_window_edge_is_not_found_as_a_shorter_one():
    # 48 alphanumerics after the prefix is not a classic token; a window edge must not
    # turn its first 36 into one. Half the overlap (60) exceeds the 52-character run.
    text = "x " * 30 + "ghp_" + "A" * 48 + " y" * 30
    for chunk in range(121, 240):
        decision = run(text, kind="prompt", chunk_chars=chunk, overlap_chars=120)
        assert decision.findings == (), chunk


def pem(label: str = "PRIVATE KEY", lines: int = 40) -> str:
    body = "\n".join(
        "".join(random.choice(string.ascii_letters) for _ in range(64)) for _ in range(lines)
    )
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def test_a_key_block_longer_than_the_overlap_is_tracked_across_windows():
    block = pem(lines=40)
    text = "intro " * 20 + block + "\noutro" * 20
    start = text.index("-----BEGIN")
    decision = run(text, kind="tool_output", chunk_chars=400, overlap_chars=100)
    assert len(block) > 2_000
    assert [(item.code, item.start, item.end) for item in decision.findings] == [
        ("secret_private_key", start, start + len(block))
    ]
    assert decision.text == text[:start] + "[SECRET]" + text[start + len(block) :]


def test_an_unterminated_key_block_runs_to_the_end_of_the_text():
    text = "intro " * 20 + pem()[:-30] + "\ntrailing" * 50
    start = text.index("-----BEGIN")
    decision = run(text, kind="tool_output", chunk_chars=300, overlap_chars=100)
    assert [(item.start, item.end) for item in decision.findings] == [(start, len(text))]


# PR 148 acceptance, A08 and A10: a key block closed by a footer only the normalised view
# shows. Each disguise folds or removes to "-----END <label>-----".
DISGUISED_FOOTERS = {
    "fullwidth-dashes": lambda label: f"-----END {label}" + "\uff0d" * 5,
    "fullwidth-end": lambda label: f"-----\uff25\uff2e\uff24 {label}-----",
    "zero-width-space": lambda label: f"-----END\u200b {label}-----",
}
FOOTERS = {"raw": lambda label: f"-----END {label}-----", **DISGUISED_FOOTERS}


ALPHANUMERIC = string.ascii_letters + string.digits


def disguised_pem(rng: random.Random, disguise: str, body_chars: int = 400) -> str:
    """A key block of ``body_chars`` between header and footer, closed by the ``disguise``
    footer (FOOTERS)."""
    label = "RSA PRIVATE KEY"
    letters = [rng.choice(string.ascii_letters) for _ in range(body_chars - 2)]
    for at in range(64, len(letters), 65):
        letters[at] = "\n"
    return f"-----BEGIN {label}-----\n{''.join(letters)}\n{FOOTERS[disguise](label)}"


def key_spans(decision: Decision) -> list[tuple[int | None, int | None]]:
    return [(f.start, f.end) for f in decision.findings if f.code == "secret_private_key"]


@pytest.mark.parametrize("disguise", sorted(DISGUISED_FOOTERS))
def test_a_key_block_closed_by_a_disguised_footer_keeps_the_text_after_it(disguise):
    block = disguised_pem(random.Random(8), disguise)
    suffix = " harmless, r\u00e9sum\u00e9 \uff46\uff55\uff4c\uff4c\n" * 3
    text = "before\n" + block + suffix
    decision = run(text, kind="tool_output")
    assert key_spans(decision) == [(7, 7 + len(block))]
    assert decision.text == "before\n[SECRET]" + suffix


@pytest.mark.parametrize("disguise", sorted(DISGUISED_FOOTERS))
def test_two_key_blocks_closed_by_disguised_footers_are_two_masks(disguise):
    rng = random.Random(9)
    first, second = disguised_pem(rng, disguise), disguised_pem(rng, disguise)
    between = "\nkept between \uff54\uff48\uff45\uff4d\n"
    text = "A\n" + first + between + second + "\nZ"
    decision = run(text, kind="tool_output")
    start = 2 + len(first) + len(between)
    assert key_spans(decision) == [(2, 2 + len(first)), (start, start + len(second))]
    assert decision.text == "A\n[SECRET]" + between + "[SECRET]\nZ"


@pytest.mark.parametrize("seed", range(16))
def test_markers_at_window_edges_give_one_finding_each_and_exact_text(seed):
    # Fixed seeds: key blocks with disguised footers and tokens, at offsets that put the
    # small windows' edges everywhere in and around them (A10).
    rng = random.Random(seed)
    parts: list[str] = []
    expected: list[tuple[str, int, int]] = []
    masked: list[str] = []
    size = 0
    for _ in range(6):
        filler = "".join(rng.choice("ab cd\n") for _ in range(rng.randrange(0, 260))) + " "
        parts.append(filler)
        masked.append(filler)
        size += len(filler)
        if rng.random() < 0.6:
            disguise = rng.choice(sorted(DISGUISED_FOOTERS))
            marker = disguised_pem(rng, disguise, rng.randrange(60, 400))
            code = "secret_private_key"
        else:
            marker = "ghp_" + "".join(rng.choice(ALPHANUMERIC) for _ in range(36))
            code = "secret_github_classic"
        parts.append(marker)
        masked.append("[SECRET]")
        expected.append((code, size, size + len(marker)))
        size += len(marker)
        parts.append(" ")
        masked.append(" ")
        size += 1
    text = "".join(parts)
    decision = run(text, kind="tool_output", chunk_chars=600, overlap_chars=200)
    secrets = [(f.code, f.start, f.end) for f in decision.findings if f.code.startswith("secret_")]
    assert secrets == expected
    assert decision.text == "".join(masked)


def test_the_longest_key_block_across_a_window_edge_keeps_the_text_around_it():
    # The longest match a detector makes (a key block whose body is MAX_PEM_CHARS long),
    # closed by a disguised footer, across the first window's end at the real sizes (A10).
    from guardtrellis.detectors.secrets import MAX_PEM_CHARS

    block = disguised_pem(random.Random(10), "fullwidth-dashes", MAX_PEM_CHARS)
    assert len(block) > engine.OVERLAP_CHARS - 200
    before = "".join(random.Random(11).choice("ab cd\n") for _ in range(90_000))
    after = " after \uff41\uff46\uff54\uff45\uff52\n" + "tail " * 2_000
    text = before + block + after
    decision = run(text, kind="tool_output")
    assert key_spans(decision) == [(len(before), len(before) + len(block))]
    assert decision.text == before + "[SECRET]" + after


# PR 148 acceptance, round 2 (A08, A10): a footer can also appear inside a key's body, so
# where the closing boundary is ambiguous the mask runs to the last candidate before the
# next header, never ending before key material.
SUFFIXES = (" harmless, résumé ｆｕｌｌ\n" * 3, " harmless, plain\n" * 3)


def ambiguous_pem(
    rng: random.Random, decoy: str, closing: str, inline: bool, body_chars: int = 400
) -> str:
    """A key block whose body holds the ``decoy`` footer after its first line (``inline``:
    inside that line), with more key material after it, closed by ``closing``."""
    block = disguised_pem(rng, closing, body_chars)
    at = block.index("\n", block.index("\n") + 1) - (20 if inline else 0)
    return block[:at] + ("" if inline else "\n") + FOOTERS[decoy]("RSA PRIVATE KEY") + block[at:]


@pytest.mark.parametrize("closing", sorted(FOOTERS))
@pytest.mark.parametrize("decoy", sorted(FOOTERS))
def test_a_key_block_with_two_candidate_footers_is_masked_to_the_last(decoy, closing):
    for inline in (False, True):
        block = ambiguous_pem(random.Random(12), decoy, closing, inline)
        for suffix in SUFFIXES:
            text = "before\n" + block + suffix
            decision = run(text, kind="tool_output")
            assert key_spans(decision) == [(7, 7 + len(block))], (inline, suffix)
            assert decision.text == "before\n[SECRET]" + suffix


# A closing footer whose last characters come from more original characters than the view
# shows, or from folded ones: the mask covers every one of them, and no more.
SEQUENCE_FOOTERS = {
    "zero-width-in-the-dashes": lambda label: f"-----END {label}----​-",
    "variation-selector-in-the-dashes": lambda label: f"-----END {label}----️-",
    "fullwidth-last-dash": lambda label: f"-----END {label}----－",
    "confusable-letters": lambda label: f"-----END {label[:-3]}KＥY-----",
}


@pytest.mark.parametrize("closing", sorted(SEQUENCE_FOOTERS))
def test_a_closing_footer_made_of_longer_sequences_is_masked_whole(closing):
    rng = random.Random(13)
    for newline in ("\n", "\r\n"):
        block = ambiguous_pem(rng, "raw", "raw", inline=True)
        block = block[: block.rindex("\n") + 1] + SEQUENCE_FOOTERS[closing]("RSA PRIVATE KEY")
        block = block.replace("\n", newline)
        for suffix in SUFFIXES:
            text = "before" + newline + block + suffix.replace("\n", newline)
            decision = run(text, kind="tool_output")
            start = len("before" + newline)
            assert key_spans(decision) == [(start, start + len(block))], (newline, suffix)
            assert decision.text == "before" + newline + "[SECRET]" + suffix.replace("\n", newline)


# Headers only the detector's own view decodes: the engine takes the block's end from the
# detector (private_key_spans), which follows the same rule.
DETECTOR_ONLY_HEADERS = {
    "html-reference": "-----BEGIN RSA PRIVATE KEY----&#45;",
    "percent-encoded": "-----BEGIN RSA PRIVATE KEY----%2D",
    "escape": "-----BEGIN RSA PRIVATE KEY----\\u002d",
    "combining-mark": "-----BEGIN RSA PRIVATE KEY-́----",
}


@pytest.mark.parametrize("header", sorted(DETECTOR_ONLY_HEADERS))
def test_a_key_block_only_the_detector_reads_is_masked_to_the_last_candidate(header):
    for closing in ("raw", "fullwidth-dashes"):
        block = ambiguous_pem(random.Random(14), "raw", closing, inline=False)
        block = DETECTOR_ONLY_HEADERS[header] + block[block.index("\n") :]
        for suffix in SUFFIXES:
            text = "before\n" + block + suffix
            decision = run(text, kind="tool_output")
            assert key_spans(decision) == [(7, 7 + len(block))], (closing, suffix)
            assert decision.text == "before\n[SECRET]" + suffix


@pytest.mark.parametrize("seed", range(8))
def test_ambiguous_key_blocks_across_window_edges_are_masked_whole(seed):
    # Fixed seeds: blocks with a decoy footer, longer than the small windows' overlap, at
    # offsets that put the windows' edges between their candidates; the text between the
    # blocks stays exact.
    rng = random.Random(seed)
    parts: list[str] = []
    masked: list[str] = []
    expected: list[tuple[int, int]] = []
    size = 0
    for _ in range(5):
        filler = "".join(rng.choice("ab cd\n") for _ in range(rng.randrange(0, 260))) + " "
        decoy, closing = rng.choice(sorted(FOOTERS)), rng.choice(sorted(FOOTERS))
        block = ambiguous_pem(rng, decoy, closing, rng.random() < 0.5, rng.randrange(130, 500))
        parts += [filler, block, " "]
        masked += [filler, "[SECRET]", " "]
        expected.append((size + len(filler), size + len(filler) + len(block)))
        size += len(filler) + len(block) + 1
    text = "".join(parts) + "ｅnd"
    decision = run(text, kind="tool_output", chunk_chars=600, overlap_chars=200)
    assert key_spans(decision) == expected
    assert decision.text == "".join(masked) + "ｅnd"


def test_a_detector_measured_block_across_a_window_edge_is_masked_to_its_last_footer():
    # Real sizes: the header only the detector reads is in the first window, its decoy
    # footer before that window's end and its closing footer after it (A10).
    rng = random.Random(15)
    block = ambiguous_pem(rng, "raw", "raw", inline=False, body_chars=12_000)
    block = DETECTOR_ONLY_HEADERS["html-reference"] + block[block.index("\n") :]
    before = "".join(rng.choice("ab cd\n") for _ in range(engine.CHUNK_CHARS - 8_000))
    assert len(before) < engine.CHUNK_CHARS < len(before) + len(block)
    assert len(before) + block.index("-----END") < engine.CHUNK_CHARS
    after = " after ａｆｔｅｒ\n" + "tail " * 2_000
    text = before + block + after
    decision = run(text, kind="tool_output")
    assert key_spans(decision) == [(len(before), len(before) + len(block))]
    assert decision.text == before + "[SECRET]" + after


def test_many_unterminated_headers_stay_linear():
    text = "-----BEGIN RSA PRIVATE KEY-----\n" * 3_000
    decision = run(text, kind="tool_output", chunk_chars=2_000, overlap_chars=400)
    assert decision.action == DecisionAction.REDACT and decision.text == "[SECRET]"


# --- the cap -----------------------------------------------------------------------------


def test_past_the_cap_the_first_findings_and_one_marker_are_listed():
    secrets = [token() for _ in range(MAX_FINDINGS + 20)]
    text = " ".join(secrets)
    decision = run(text, kind="prompt", chunk_chars=4_000, overlap_chars=400)
    assert decision.action == DecisionAction.BLOCK
    assert len(decision.findings) == MAX_FINDINGS + 1
    assert decision.findings[-1] == Finding(OVER_CAP)
    assert dict(decision.classes) == {"secret": MAX_FINDINGS + 20, "over_cap": 1}
    starts = [item.start for item in decision.findings[:-1]]
    assert starts == sorted(starts) and starts[0] == 0


@pytest.mark.parametrize("count", [MAX_FINDINGS - 1, MAX_FINDINGS])
def test_a_redaction_within_the_cap_masks_every_finding_and_keeps_the_rest(count):
    secrets = [token() for _ in range(count)]
    text = " ".join(f"<{index}> {item}" for index, item in enumerate(secrets))
    decision = run(text, kind="tool_output")
    assert decision.action == DecisionAction.REDACT
    assert len(decision.findings) == count and OVER_CAP not in decision.counts()
    expected = " ".join(f"<{index}> [SECRET]" for index in range(count))
    assert decision.text == decision.masked == expected


@pytest.mark.parametrize("count", [MAX_FINDINGS + 1, MAX_FINDINGS + 30, 5_000])
def test_a_redaction_past_the_cap_masks_the_overflowing_window_whole(count):
    # PR 148 acceptance, A12: one window holds more findings than a detector lists, and
    # the owners chose to mask that window whole rather than finding by finding (int fix
    # 3, B). The report still lists MAX_FINDINGS and one marker.
    secrets = [token() for _ in range(count)]
    text = " ".join(f"<{index}> {item}" for index, item in enumerate(secrets))
    decision = run(text, kind="tool_output")
    assert decision.action == DecisionAction.REDACT
    assert len(decision.findings) == MAX_FINDINGS + 1
    assert decision.findings[-1] == Finding(OVER_CAP)
    assert dict(decision.classes)["over_cap"] == 1
    assert decision.text == decision.masked == "[SECRET]"


def test_past_the_cap_only_the_overflowing_window_is_masked_whole():
    # The first window lists its findings and masks each; the next one overflows and is
    # masked whole, so the text before it stays exactly.
    filler = "".join(random.Random(148).choice("abc def\n") for _ in range(90_000))
    secrets = [token() for _ in range(300)]
    text = filler + " " + " ".join(secrets)
    decision = run(text, kind="tool_output")
    assert decision.action == DecisionAction.REDACT and decision.text is not None
    kept = engine.CHUNK_CHARS - engine.OVERLAP_CHARS  # where the second window starts
    assert decision.text == filler[:kept] + "[SECRET]"


def test_a_custom_detector_that_stays_capped_gets_its_window_masked_whole():
    # A custom scanner that cannot list everything: the rest cannot be located, so the
    # redaction covers the window rather than leak them.
    secrets = [token() for _ in range(MAX_FINDINGS + 30)]
    text = " ".join(secrets)

    class Capped:
        name = "capped"

        def scan(self, window: str, *, stage: Stage) -> Check:
            found = [m for m in re.finditer(r"ghp_[A-Za-z0-9]{36}", window)][:MAX_FINDINGS]
            listed = tuple(Finding("secret_github_classic", m.start(), m.end()) for m in found)
            return Check(Action.BLOCK, (*listed, Finding(OVER_CAP)))

    detectors = [Detector("capped", frozenset({"secret"}), Capped, normalized=False)]
    decision = run(text, kind="tool_output", detectors=detectors)
    assert decision.action == DecisionAction.REDACT
    assert decision.findings[-1] == Finding(OVER_CAP)
    assert decision.text is not None and not any(item in decision.text for item in secrets)


_GITHUB = re.compile(r"ghp_[A-Za-z0-9]{36}")


class _Stateful:
    """Reports each window once; a second scan of the same text answers allow (a cache)."""

    name = "stateful"

    def __init__(self) -> None:
        self.seen: set[str] = set()

    def scan(self, window: str, *, stage: Stage) -> Check:
        if window in self.seen:
            return Check()
        self.seen.add(window)
        found = [
            Finding("secret_github_classic", m.start(), m.end()) for m in _GITHUB.finditer(window)
        ]
        if len(found) > MAX_FINDINGS:
            return Check(Action.BLOCK, (*found[:MAX_FINDINGS], Finding(OVER_CAP)))
        return Check(Action.BLOCK, tuple(found)) if found else Check()


class _Truncating:
    """Lists its first MAX_FINDINGS again on the second scan, without the marker."""

    name = "truncating"

    def __init__(self) -> None:
        self.calls = 0

    def scan(self, window: str, *, stage: Stage) -> Check:
        self.calls += 1
        found = [
            Finding("secret_github_classic", m.start(), m.end()) for m in _GITHUB.finditer(window)
        ]
        if len(found) > MAX_FINDINGS:
            tail = (Finding(OVER_CAP),) if self.calls == 1 else ()
            return Check(Action.BLOCK, (*found[:MAX_FINDINGS], *tail))
        return Check(Action.BLOCK, tuple(found)) if found else Check()


class _Shifted:
    """Answers the second scan with more findings, but not the ones it listed first."""

    name = "shifted"

    def __init__(self) -> None:
        self.calls = 0

    def scan(self, window: str, *, stage: Stage) -> Check:
        self.calls += 1
        found = [
            Finding("secret_github_classic", m.start(), m.end()) for m in _GITHUB.finditer(window)
        ]
        if len(found) > MAX_FINDINGS and self.calls == 1:
            return Check(Action.BLOCK, (*found[:MAX_FINDINGS], Finding(OVER_CAP)))
        return Check(Action.BLOCK, tuple(found[1:])) if found else Check()


@pytest.mark.parametrize("detector", [_Stateful, _Truncating, _Shifted])
def test_a_second_answer_that_does_not_cover_the_first_masks_the_window_whole(detector):
    # Int fix 3 review (S2): the masking pass is trusted only when it holds every finding
    # the capped answer listed and more; otherwise the whole window is masked.
    secrets = [token() for _ in range(MAX_FINDINGS + 44)]
    text = "\n".join(secrets)
    detectors = [Detector(detector.name, frozenset({"secret"}), detector, normalized=False)]
    decision = run(text, kind="tool_output", detectors=detectors)
    assert decision.action == DecisionAction.REDACT
    assert decision.text is not None and not [item for item in secrets if item in decision.text]


class _PartlyCapped:
    """Review 2 (N1): lists 257 findings the second time, without the marker."""

    name = "partly"

    def __init__(self) -> None:
        self.calls = 0

    def scan(self, window: str, *, stage: Stage) -> Check:
        self.calls += 1
        found = [
            Finding("secret_github_classic", m.start(), m.end()) for m in _GITHUB.finditer(window)
        ]
        if len(found) > MAX_FINDINGS:
            if self.calls == 1:
                return Check(Action.BLOCK, (*found[:MAX_FINDINGS], Finding(OVER_CAP)))
            return Check(Action.BLOCK, tuple(found[: MAX_FINDINGS + 1]))
        return Check(Action.BLOCK, tuple(found)) if found else Check()


class _OneSpan:
    """Review 2 (N1): one span from the first to the 256th finding and one character more."""

    name = "onespan"

    def __init__(self) -> None:
        self.calls = 0

    def scan(self, window: str, *, stage: Stage) -> Check:
        self.calls += 1
        found = [
            Finding("secret_github_classic", m.start(), m.end()) for m in _GITHUB.finditer(window)
        ]
        if len(found) > MAX_FINDINGS:
            if self.calls == 1:
                return Check(Action.BLOCK, (*found[:MAX_FINDINGS], Finding(OVER_CAP)))
            last = found[MAX_FINDINGS - 1]
            assert last.end is not None
            return Check(
                Action.BLOCK, (Finding("secret_github_classic", found[0].start, last.end + 1),)
            )
        return Check(Action.BLOCK, tuple(found)) if found else Check()


@pytest.mark.parametrize("detector", [_PartlyCapped, _OneSpan])
def test_a_custom_scanner_that_does_not_declare_it_lists_everything_is_masked_whole(detector):
    # Only scanners that set lists_every_finding get a masking pass; the built-ins do.
    secrets = [token() for _ in range(MAX_FINDINGS + 44)]
    text = "\n".join(secrets)
    detectors = [Detector(detector.name, frozenset({"secret"}), detector, normalized=False)]
    decision = run(text, kind="tool_output", detectors=detectors)
    assert decision.text is not None and not [item for item in secrets if item in decision.text]
    from guardtrellis import scanners

    # Of the built-ins only the invisible-character scanner, whose findings are removed
    # rather than masked, is located one by one past the cap (A12).
    listing = {
        cls: getattr(cls, "lists_every_finding", False) is True
        for cls in (
            scanners.SecretScanner,
            scanners.PIIScanner,
            scanners.InvisibleScanner,
            scanners.LiteralScanner,
        )
    }
    assert listing == {cls: cls is scanners.InvisibleScanner for cls in listing}


def test_the_second_pass_maps_masks_from_the_normalized_text_only():
    from guardtrellis.guard import uncapped_findings_enabled

    class Normalized(Returns):
        lists_every_finding = True

        def scan(self, text: str, *, stage: Stage) -> Check:
            if text != "abcdef":
                return Check()
            first = Finding("secret_github_classic", 1, 4)
            last = Finding("secret_github_classic", 5, 6)
            more = last if uncapped_findings_enabled() else Finding(OVER_CAP)
            return Check(Action.BLOCK, (first, more))

    detector = Detector("normalized", frozenset({"secret"}), Normalized)
    decision = run("abc\u200bdef", kind="tool_output", detectors=[detector])
    assert decision.findings == (Finding("secret_github_classic", 1, 5), Finding(OVER_CAP))
    assert decision.text == "a[SECRET]e[SECRET]"


def test_the_masking_pass_runs_only_where_it_can_redact():
    calls: list[bool] = []

    class Spy:
        name = "spy"
        lists_every_finding = True

        def __init__(self) -> None:
            self.inner = InvisibleScanner(action=Action.BLOCK)

        def scan(self, text: str, *, stage: Stage) -> Check:
            from guardtrellis.guard import uncapped_findings_enabled

            calls.append(uncapped_findings_enabled())
            return self.inner.scan(text, stage=stage)

    detectors = [Detector("spy", frozenset({"invisible"}), Spy, normalized=False)]
    text = "x​" * 600
    for policy, kind, expected in [
        ("audit", "tool_output", False),
        ("agent-default", "prompt", False),
        ("agent-default", "tool_output", True),
    ]:
        calls.clear()
        decision = run(text, policy=policy, kind=kind, detectors=detectors)
        assert any(calls) is expected, (policy, kind)
        assert decision.findings[-1] == Finding(OVER_CAP)
    assert decision.text == "x" * 600


def test_a_window_full_of_invisible_characters_is_masked_quickly_and_in_little_memory():
    # Int fix 3 review (S1): a million U+200B (a fetched web page can hold them) took 15 s
    # and 800 MB once every one was a finding. Runs are spans now: well within 2x of
    # masking the windows whole.
    import time
    import tracemalloc

    text = "​" * 999_000
    started = time.perf_counter()
    decision = decide(text, policy="agent-default", host="claude-code", event="PostToolUse")
    elapsed = time.perf_counter() - started
    assert decision.action == DecisionAction.REDACT and decision.text == ""
    assert elapsed < 8.0, elapsed
    tracemalloc.start()
    try:
        decide(text, policy="agent-default", host="claude-code", event="PostToolUse")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 64 * 1024 * 1024, peak


def test_past_the_masking_bound_a_window_fails_closed_with_its_own_code():
    # Separate findings (not one run) past guard.MAX_MASKED_FINDINGS in one window, from a
    # custom scanner that asks to be located one by one and whose findings need spans to
    # mask (a literal of three characters).
    from guardtrellis import LiteralScanner
    from guardtrellis.guard import MAX_MASKED_FINDINGS

    class Listing(LiteralScanner):
        lists_every_finding = True

    detectors = [
        Detector("literal", frozenset({"secret"}), lambda: Listing(["k9z"]), normalized=False)
    ]
    text = "k9z " * (MAX_MASKED_FINDINGS + 10)
    decision = decide(text, kind="tool_output", detectors=detectors)
    assert decision.action == DecisionAction.BLOCK and decision.text is None
    assert "mask_limit_exceeded" in decision.counts()
    under = "k9z " * (MAX_MASKED_FINDINGS - 10)
    decision = decide(under, kind="tool_output", detectors=detectors)
    assert decision.action == DecisionAction.REDACT
    assert decision.text == "[SECRET] " * (MAX_MASKED_FINDINGS - 10)


@pytest.mark.parametrize(
    "unit",
    ["x\u200b", "Do\u00adnau\u00addam\u00adpf\u00adschiff ", "a\u200b\u200cb\u2060", "\u200b"],
    ids=["every-other", "soft-hyphens", "mixed", "only"],
)
def test_invisible_characters_however_dense_are_removed_exactly(unit):
    # Review 3 (N5): past the masking pass's bound, invisible characters are still removed
    # one by one (removal needs no spans), never the whole output withheld.
    from guardtrellis.guard import MAX_MASKED_FINDINGS

    text = (unit * (4 * MAX_MASKED_FINDINGS))[: engine.MAX_SCAN_CHARS - 1000]
    decision = decide(text, policy="agent-default", host="claude-code", event="PostToolUse")
    assert decision.action == DecisionAction.REDACT
    assert "mask_limit_exceeded" not in decision.counts()
    visible = "".join(char for char in text if unicodedata.category(char) not in ("Cf", "Cc"))
    assert decision.text == visible


def test_every_scan_error_code_is_listed_past_the_cap():
    # Int fix 3 review (N3): more findings than the cap before the scan budget runs out.
    secrets = " ".join(token() for _ in range(MAX_FINDINGS + 50))
    decision = run(
        secrets + " " * 400,
        kind="prompt",
        chunk_chars=4_000,
        overlap_chars=400,
        scan_chars=len(secrets) - 200,
    )
    assert decision.findings[-1] == Finding(OVER_CAP)
    assert "scan_budget_exceeded" in decision.counts()
    assert len(decision.findings) == MAX_FINDINGS + 1


def encoded_decoys(count: int) -> str:
    """Encoded runs that decode to harmless text, one per line behind a key."""
    import base64

    rng = random.Random(9)
    return "\n".join(
        "note: " + base64.b64encode(f"release notes for build {rng.random()}".encode()).decode()
        for _ in range(count)
    )


@pytest.mark.parametrize("kind", ["prompt", "tool_output"])
@pytest.mark.parametrize("count", [MAX_FINDINGS - 1, MAX_FINDINGS, MAX_FINDINGS + 1, 300])
def test_partial_coverage_keeps_a_reported_slot_at_the_cap(kind, count):
    # PR 148 acceptance, A09 and C06: at 257 findings the secret scanner stopped reading
    # at the cap, before the encoded pass could note that it ran out of budget.
    from guardtrellis._secret_formats import MAX_ENCODED_CANDIDATES

    text = (
        encoded_decoys(MAX_ENCODED_CANDIDATES + 5) + "\n" + " ".join(token() for _ in range(count))
    )
    decision = decide(text, kind=kind)
    assert decision.findings[0] == Finding("coverage_partial_encoded")
    assert dict(decision.classes)["coverage_partial"] == 1
    over = count >= MAX_FINDINGS  # the note and 256 secrets are past the report's cap
    assert (decision.findings[-1] == Finding(OVER_CAP)) is over
    assert len(decision.findings) == (MAX_FINDINGS + 1 if over else count + 1)


def test_over_cap_in_audit_only_warns():
    text = " ".join(token() for _ in range(MAX_FINDINGS + 1))
    decision = run(text, policy="audit", kind="prompt")
    assert decision.action == DecisionAction.WARN and decision.text == text
    assert decision.findings[-1] == Finding(OVER_CAP)


def test_engine_scans_with_capped_findings_even_though_the_default_is_legacy():
    seen: list[Check] = []

    class Spy:
        name = "spy"

        def __init__(self) -> None:
            self.inner = InvisibleScanner(action=Action.BLOCK)

        def scan(self, text: str, *, stage: Stage) -> Check:
            seen.append(self.inner.scan(text, stage=stage))
            return seen[-1]

    detectors = [Detector("spy", frozenset({"invisible"}), Spy, normalized=False)]
    run("\u200b" * 300, kind="prompt", detectors=detectors)
    assert seen and seen[0].findings[-1] == Finding(OVER_CAP)
    assert not capped_findings_enabled()
    legacy = InvisibleScanner().scan("\u200b" * 300, stage=Stage.INPUT)
    assert legacy.action == Action.ERROR


def test_policies_module_and_engine_agree_on_actions():
    assert tuple(DecisionAction) == policies.ACTIONS


def test_nothing_that_carries_scanned_text_prints_it():
    secret = token()
    disguised = secret[:6] + "​" + secret[6:]
    text = f"key {disguised} and {fullwidth(secret)}"
    view = normalize(text)
    assert view is not None and secret in view.text
    cut, _ = view.cut(20)
    decision = decide(text, kind="tool_output", classify=classify)
    found = find(text, engine.default_detectors())
    shown = [repr(view), str(view), repr(cut), repr(decision), str(decision), repr(found)]
    shown += [repr(hit) for hit in found.hits] + [repr(decision.diagnostics())]
    for error_call in (lambda: view.span(5, 2), lambda: view.span(0, len(view.text) + 1)):
        with pytest.raises(ValueError) as error:
            error_call()
        shown.append(str(error.value))
    for item in shown:
        assert secret not in item and secret[6:] not in item and fullwidth(secret) not in item


def test_severity_comes_from_the_table(monkeypatch):
    table = policies.load_table()
    assert {action: action.severity for action in DecisionAction} == dict(table["severity"])
    assert policies.SEVERITY == dict(table["severity"])
    # Reorder the table's severities: the engine must follow them, not the enum's order.
    flipped = {**dict(table["severity"]), "warn": 9}
    monkeypatch.setattr(policies, "SEVERITY", flipped)
    assert (
        resolve_action(policy="agent-default", kind="prompt", classes=["secret", "pii"]) == "warn"
    )


def test_every_event_kind_gets_a_stage_including_new_ones():
    for kind in (*policies.EVENT_KINDS, "model_response", "file_write"):
        assert isinstance(engine._stage(kind), Stage)
    assert engine._stage("prompt") == Stage.INPUT
    assert engine._stage("tool_output") == Stage.TOOL


def test_detector_classes_come_from_the_catalogue():
    catalogue, finding_class = engine._catalogue()
    secret_family = {cls for code, cls in catalogue.items() if code.startswith("secret_")}
    pii_family = {cls for code, cls in catalogue.items() if code.startswith("pii_")}
    by_name = {item.name: item.classes for item in engine.default_detectors()}
    for name, classes in by_name.items():
        if name == "pii":
            assert classes == frozenset(pii_family | {finding_class("pii_x")})
        elif name == "invisible":
            assert classes == frozenset({catalogue["invisible_control"]})
        else:
            assert classes == frozenset(secret_family | {finding_class("secret_x")})


def sample_corpus() -> str:
    alphabet = string.ascii_letters + string.digits
    stripe = "sk_live_" + "".join(random.choice(alphabet) for _ in range(24))
    return "\n".join(
        [
            token(),
            "github_pat_" + "".join(random.choice(alphabet + "_") for _ in range(82)),
            "AKIA" + "".join(random.choice(string.ascii_uppercase) for _ in range(16)),
            pem(lines=3),
            "postgresql://app:" + token() + "@db.example.invalid/x",
            "mongodb+srv://app:pw" + token()[4:] + "@cluster.example.invalid/x",
            stripe,
            "dev@example.org +12025550123 123-45-6789",
            "a​b‮c\x00",
        ]
    )


def test_every_code_a_detector_emits_falls_in_its_declared_classes():
    _, finding_class = engine._catalogue()
    text = sample_corpus()
    seen = set()
    for detector in engine.default_detectors():
        check = detector.scanner().scan(text, stage=Stage.INPUT)
        assert check.action != Action.ERROR, detector.name
        for item in check.findings:
            seen.add(item.code)
            assert finding_class(item.code) in detector.classes, (detector.name, item.code)
    assert {"secret_github_classic", "secret_postgresql_uri", "pii_email"} <= seen
    assert "invisible_control" in seen and "secret_stripe_secret_live" in seen


def test_a_uri_budget_failure_keeps_the_windows_other_secret_findings():
    # 300 password-free URIs in a few kilobytes exhaust the URI detector's 256-candidate
    # budget. That still fails closed, but the GitHub token beside them is still found.
    secret = token()
    text = (
        secret
        + "\n"
        + "\n".join(f"postgres://db{index}.example.invalid/app" for index in range(300))
    )
    decision = run(text, kind="tool_output")
    assert decision.action == DecisionAction.BLOCK
    codes = {item.code for item in decision.findings}
    assert {"secret_github_classic", "connection_string_limit_exceeded"} <= codes


def test_uri_candidates_spread_over_a_large_output_do_not_exhaust_the_budget():
    # 300 password-free URIs, one every ~330 characters: no 32,800-character window holds
    # 256 of them, so the output is redacted for its one token rather than blocked.
    secret = token()
    filler = "x" * 300
    lines = [f"{filler} postgres://db{index}.example.invalid/app" for index in range(300)]
    text = "\n".join(lines[:150] + [secret] + lines[150:])
    assert len(text) > 100_000
    decision = run(text, kind="tool_output")
    assert decision.action == DecisionAction.REDACT, decision.findings
    assert [item.code for item in decision.findings] == ["secret_github_classic"]
    assert decision.text is not None and secret not in decision.text


def test_detector_windows_respect_the_overlap():
    with pytest.raises(ValueError):
        Detector("x", frozenset({"secret"}), Returns, window_chars=engine.OVERLAP_CHARS)
    with pytest.raises(ValueError):
        Detector("x", frozenset({"secret"}), Returns, window_chars=engine.CHUNK_CHARS + 1)


class LongRuns:
    """A stand-in for a format almost as long as the overlap: runs of exactly 59 'Z's."""

    name = "long"
    pattern = re.compile(r"(?<!Z)Z{59}(?!Z)")

    def scan(self, text: str, *, stage: Stage) -> Check:
        found = tuple(
            Finding("secret_github_classic", match.start(), match.end())
            for match in self.pattern.finditer(text)
        )
        return Check(Action.BLOCK, found) if found else Check()


def test_a_match_one_shorter_than_the_overlap_is_found_once_at_every_offset():
    # OVERLAP_CHARS is the one constant to set to the longest match: every match shorter
    # than the overlap lies inside some window with a character of context on each side.
    detectors = [Detector("long", frozenset({"secret"}), LongRuns)]
    sizes = {"chunk_chars": 120, "overlap_chars": 60}
    for offset in range(1, 300):
        text = "." * offset + "Z" * 59 + "." * (360 - offset)
        found = run(text, kind="prompt", detectors=detectors, **sizes).findings
        assert [(item.start, item.end) for item in found] == [(offset, offset + 59)], offset
        longer = "." * offset + "Z" * 60 + "." * (360 - offset)
        assert run(longer, kind="prompt", detectors=detectors, **sizes).findings == (), offset


def test_the_budget_edge_never_makes_a_token():
    # Cutting 48 alphanumerics after the prefix at the budget, right after the 36th, must
    # not make a token; the unread part starts one overlap before the edge.
    text = "x " * 60 + "ghp_" + "A" * 48 + " tail" * 50
    decision = run(text, kind="prompt", chunk_chars=200, overlap_chars=80, scan_chars=160)
    assert decision.findings == (Finding(UNREAD, 80, len(text)),)
    assert decision.action == DecisionAction.BLOCK
    whole = run(text, kind="prompt", chunk_chars=200, overlap_chars=80, scan_chars=len(text))
    assert whole.findings == ()


def test_a_key_header_inside_the_budget_is_still_listed_through_the_end():
    text = "intro " + pem(lines=20) + " outro" * 10
    decision = run(text, kind="tool_output", chunk_chars=200, overlap_chars=80, scan_chars=106)
    keys = [item for item in decision.findings if item.code == "secret_private_key"]
    assert [(item.start, item.end) for item in keys] == [(6, len(text))]
    assert decision.action == DecisionAction.BLOCK and decision.masked is None


def test_findings_are_classified_by_code_and_an_error_answer_still_fails_closed():
    check = Check(Action.ERROR, (Finding("coverage_partial_encoded"),))
    hits = find("abc", returning(check)).hits
    assert engine.Hit(Finding("scanner_error"), "fixed", failed=True) in hits
    decision = run("abc", kind="prompt", detectors=returning(check))
    assert {item.code for item in decision.findings} == {
        "coverage_partial_encoded",
        "scanner_error",
    }
    assert dict(decision.classes) == {"coverage_partial": 1, "scan_error": 1}
    assert decision.action == DecisionAction.BLOCK
    check = Check(Action.WARN, (Finding("connection_string_limit_exceeded"),))
    decision = run("abc", kind="prompt", detectors=returning(check))
    assert decision.action == DecisionAction.BLOCK
    assert dict(decision.classes) == {"scan_error": 1}


def test_span_less_and_zero_width_findings_are_position_free():
    for finding in (Finding("coverage_partial_encoded"), Finding("coverage_partial_encoded", 2, 2)):
        check = Check(Action.WARN, (finding,))
        decision = run("private draft", kind="prompt", detectors=returning(check))
        assert decision.action == DecisionAction.WARN
        assert decision.findings == (Finding("coverage_partial_encoded"),)
        assert "private" not in repr(decision) + repr(decision.diagnostics())


@pytest.mark.parametrize("delta", [-1, 0, 1], ids=["under", "exact", "over"])
@pytest.mark.parametrize("plain", ["", "abcd "], ids=["fold-edge", "plain-edge"])
@pytest.mark.parametrize("fold", [chr(0xFF21), chr(0xFB00), chr(0x33C2)], ids=["1x", "2x", "4x"])
def test_a_view_ending_at_the_budget_never_hides_what_follows(fold, plain, delta):
    # The view of everything before the fullwidth token is `edge` characters: the budget
    # lands one under, exactly on, or one over it, after a run of 1x, 2x or 4x folds or
    # after plain text. The token is never read whole, so the rest must fail closed.
    secret = token()
    width = len(unicodedata.normalize("NFKC", fold))
    head = fold * 30 + " " + plain
    edge = 30 * width + 1 + len(plain)
    text = head + fullwidth(secret) + " tail"
    decision = run(text, kind="prompt", chunk_chars=200, overlap_chars=80, scan_chars=edge + delta)
    unread = [item for item in decision.findings if item.code == UNREAD]
    assert decision.action == DecisionAction.BLOCK
    assert len(unread) == 1 and unread[0].start <= len(head)


def test_the_unread_part_backs_off_by_the_overlap_in_scanned_characters():
    # Invisible characters vanish from the view, so a token's span in the text can be
    # longer than the overlap; the back-off is measured in the view, where it is short.
    secret = token()
    disguised = "​".join(secret)  # 79 characters in the text, 40 in the view
    text = "a " * 40 + disguised + " " + "b " * 40
    start = text.index(secret[0] + "​")
    for scan in range(80, 200):
        decision = run(text, kind="prompt", chunk_chars=200, overlap_chars=50, scan_chars=scan)
        found = [item for item in decision.findings if item.code == "secret_github_classic"]
        unread = [item for item in decision.findings if item.code == UNREAD]
        if found:
            assert found == [Finding("secret_github_classic", start, start + len(disguised))]
        else:
            assert unread and unread[0].start <= start, scan


@pytest.mark.parametrize("delta", [-1, 0, 1], ids=["under", "exact", "over"])
@pytest.mark.parametrize("fold", [chr(0xFB00), chr(0x33C2)], ids=["2x", "4x"])
def test_a_budget_inside_a_run_of_expansions_never_hides_what_follows(fold, delta):
    # The whole text fits the budget but its view does not, so the budget lands inside
    # the run of folds: one under, exactly on, or one over a character's expansion.
    secret = token()
    width = len(unicodedata.normalize("NFKC", fold))
    text = fold * 100 + " " + fullwidth(secret)
    scan = width * -(-(len(text) + 10) // width) + delta
    assert len(text) < scan < width * 100
    decision = run(text, kind="prompt", chunk_chars=200, overlap_chars=80, scan_chars=scan)
    unread = [item for item in decision.findings if item.code == UNREAD]
    assert decision.action == DecisionAction.BLOCK
    assert len(unread) == 1 and unread[0].start <= 100
