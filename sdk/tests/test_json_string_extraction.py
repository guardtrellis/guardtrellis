"""Tests for the JSON string value extraction pass (find_json_strings), issue #137."""

import json

from guardtrellis import Action, PIIScanner, SecretScanner, Stage
from guardtrellis._secret_formats import (
    COVERAGE_PARTIAL_JSON,
    MAX_JSON_STRING_CHARS,
    find_json_strings,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _secret_scanner():
    return SecretScanner(action=Action.BLOCK)


def _pii_scanner():
    return PIIScanner(action=Action.REDACT)


def _collect(text, find):
    """Run find_json_strings and return list of findings."""
    return list(find_json_strings(text, find))


def _fake_openai_key():
    """A plausible sk-proj- key (>48 mixed-case alphanum chars)."""
    return "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4"


# ---------------------------------------------------------------------------
# 1-3: Double-encoded bypass (the core gap this fixes)
# ---------------------------------------------------------------------------


class TestDoubleEncodedBypass:
    """Secrets/PII where unicode escapes in JSON hide the prefix from direct scan."""

    def test_secret_prefix_unicode_escaped_in_json(self):
        """JSON unicode escapes \\uXXXX hide the prefix from direct regex scan.
        After json.loads the value is 'sk-proj-...' which _direct matches."""
        # Raw JSON has sk (JSON escapes for 's' and 'k') — direct scan
        # sees literal backslash-u sequences and misses sk-proj-.  json.loads decodes
        # them, so find_json_strings catches it.
        body = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4"
        text = '{"key": "\\u0073\\u006b-proj-' + body + '"}'
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        codes = [f.code for f in findings]
        assert any("openai" in c or "secret_" in c for c in codes), (
            f"Expected a secret finding for unicode-escaped key, got {codes}"
        )

    def test_pii_email_at_unicode_escaped(self):
        """@ as \\u0040 in JSON hides the email from direct scan; JSON pass decodes it."""
        text = '{"email": "user\\u0040example.com"}'
        scanner = _pii_scanner()
        findings = _collect(text, scanner._direct)
        codes = [f.code for f in findings]
        assert any("pii_email" in c for c in codes), (
            f"Expected pii_email for unicode-escaped @, got {codes}"
        )

    def test_fully_unicode_escaped_prefix(self):
        """Every character of the prefix as JSON \\uXXXX escapes."""
        prefix = "sk-proj-"
        escaped_prefix = "".join(f"\\u{ord(c):04x}" for c in prefix)
        body = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4"
        text = '{"key": "' + escaped_prefix + body + '"}'
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        codes = [f.code for f in findings]
        assert any("openai" in c or "secret_" in c for c in codes), (
            f"Expected secret finding for fully escaped key, got {codes}"
        )


# ---------------------------------------------------------------------------
# 4-9: Structural
# ---------------------------------------------------------------------------


class TestStructural:
    def test_non_json_text_no_findings(self):
        """Plain prose does not trigger the JSON pass and does not crash."""
        scanner = _secret_scanner()
        findings = _collect("This is just plain text, nothing JSON here.", scanner._direct)
        assert findings == []

    def test_invalid_json_no_findings(self):
        """Malformed JSON does not crash and yields nothing."""
        scanner = _secret_scanner()
        findings = _collect("{not valid json at all!!", scanner._direct)
        assert findings == []

    def test_nested_json_objects(self):
        """Strings at all nesting levels are scanned."""
        key = _fake_openai_key()
        text = json.dumps({"a": {"b": {"c": key}}})
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        codes = [f.code for f in findings]
        assert any("openai" in c or "secret_" in c for c in codes)

    def test_json_arrays(self):
        """String elements inside arrays are scanned."""
        key = _fake_openai_key()
        text = json.dumps(["safe", key, "also safe"])
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        codes = [f.code for f in findings]
        assert any("openai" in c or "secret_" in c for c in codes)

    def test_empty_and_non_string_values_safe(self):
        """Empty strings, numbers, bools and null don't crash."""
        text = json.dumps({"a": "", "b": 42, "c": True, "d": None, "e": []})
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        # No secrets planted, no findings expected (and no crash).
        secret_findings = [f for f in findings if f.code != COVERAGE_PARTIAL_JSON]
        assert secret_findings == []

    def test_mixed_some_secrets_some_clean(self):
        """Only the value with a secret produces a finding."""
        key = _fake_openai_key()
        text = json.dumps({"safe": "hello world", "token": key, "count": 42})
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        codes = [f.code for f in findings if f.code != COVERAGE_PARTIAL_JSON]
        assert len(codes) >= 1
        assert all("openai" in c or "secret_" in c for c in codes)


# ---------------------------------------------------------------------------
# 10-11: Offset tracking
# ---------------------------------------------------------------------------


class TestOffsetTracking:
    def test_finding_offsets_map_to_original(self):
        """Offsets in findings point to the secret's location in the original JSON text."""
        key = _fake_openai_key()
        text = json.dumps({"token": key})
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        spanned = [f for f in findings if f.start is not None and f.end is not None]
        assert len(spanned) >= 1
        for f in spanned:
            extracted = text[f.start : f.end]
            # The extracted slice must contain the key (or its prefix at minimum).
            assert "sk-proj-" in extracted, (
                f"Offset [{f.start}:{f.end}] -> {extracted!r} doesn't contain the key"
            )

    def test_redaction_edits_reference_correct_positions(self):
        """When scanning through PIIScanner, edits point at correct original-text spans."""
        email = "alice@example.com"
        text = json.dumps({"contact": email})
        scanner = _pii_scanner()
        check = scanner.scan(text, stage=Stage.OUTPUT)
        if check.edits:
            for edit in check.edits:
                extracted = text[edit.start : edit.end]
                assert email in extracted or extracted in email, (
                    f"Edit [{edit.start}:{edit.end}] -> {extracted!r} doesn't match email"
                )


# ---------------------------------------------------------------------------
# 12: Budget / coverage_partial_json
# ---------------------------------------------------------------------------


class TestBudget:
    def test_coverage_partial_json_emitted_on_budget_exceeded(self):
        """When total decoded chars exceed MAX_JSON_STRING_CHARS, the sentinel is emitted."""
        # Build a JSON object with enough string data to blow the budget.
        # Each value is a chunk of MAX_JSON_STRING_CHARS // 5 chars, 6 values -> over budget.
        chunk_size = MAX_JSON_STRING_CHARS // 5
        data = {f"k{i}": "x" * chunk_size for i in range(6)}
        text = json.dumps(data)
        scanner = _secret_scanner()
        findings = _collect(text, scanner._direct)
        codes = [f.code for f in findings]
        assert COVERAGE_PARTIAL_JSON in codes, (
            f"Expected {COVERAGE_PARTIAL_JSON} when budget exceeded, got {codes}"
        )


# ---------------------------------------------------------------------------
# 13-14: Integration through scan()
# ---------------------------------------------------------------------------


class TestIntegration:
    def test_secret_scanner_scan_blocks_unicode_escaped(self):
        """SecretScanner.scan() catches a unicode-escaped secret end-to-end."""
        body = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4"
        text = '{"key": "\\u0073\\u006b-proj-' + body + '"}'
        scanner = _secret_scanner()
        check = scanner.scan(text, stage=Stage.OUTPUT)
        assert check.action == Action.BLOCK, (
            f"Expected BLOCK for unicode-escaped secret, got {check.action}"
        )

    def test_pii_scanner_scan_redacts_unicode_escaped(self):
        """PIIScanner.scan() catches a unicode-escaped email end-to-end."""
        text = '{"email": "user\\u0040example.com"}'
        scanner = _pii_scanner()
        check = scanner.scan(text, stage=Stage.OUTPUT)
        assert check.action in (Action.REDACT, Action.BLOCK, Action.WARN), (
            f"Expected non-ALLOW action for unicode-escaped PII, got {check.action}"
        )
        codes = [f.code for f in check.findings]
        assert any("pii_email" in c for c in codes), f"Expected pii_email finding, got {codes}"
