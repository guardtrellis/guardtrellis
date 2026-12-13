"""Prove the existing view layer catches single-backslash \\uXXXX JSON escapes.

Part 1 of issue #137: the normalize pass already decodes backslash-u sequences,
so escaped secrets and PII are detected and redacted in the original text.
"""

from guardtrellis import Action, Guard, PIIScanner, SecretScanner, Stage

# --- helpers ---

BS = chr(92)  # single backslash, avoids Python interpreting \uXXXX


def _u(char: str) -> str:
    """Return the JSON-style backslash-u escape for a single character."""
    return f"{BS}u{ord(char):04x}"


def _escape_all(text: str) -> str:
    """Escape every character as \\uXXXX."""
    return "".join(_u(c) for c in text)


# A realistic OpenAI key long enough to match the prefix detector.
OPENAI_KEY = "sk-proj-" + "A" * 20 + "a" * 20 + "1234567890ab"
EMAIL = "test@example.com"
SSN = "123-45-6789"


# --- secret detection through JSON escapes ---


class TestSecretJsonEscape:
    """SecretScanner with normalize=True catches \\uXXXX-escaped secrets."""

    def _guard(self):
        return Guard(output_scanners=[SecretScanner(action=Action.REDACT)])

    def test_prefix_escaped(self):
        """'s' and 'k' of 'sk-proj-' escaped, rest plain."""
        escaped = _u("s") + _u("k") + OPENAI_KEY[2:]
        result = self._guard().scan(escaped, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT
        assert OPENAI_KEY not in (result.text or "")

    def test_prefix_fully_escaped(self):
        """Entire 'sk-proj-' prefix escaped."""
        prefix_escaped = _escape_all("sk-proj-") + OPENAI_KEY[8:]
        result = self._guard().scan(prefix_escaped, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT

    def test_entire_key_escaped(self):
        """Every character of the key is \\uXXXX-escaped."""
        fully = _escape_all(OPENAI_KEY)
        result = self._guard().scan(fully, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT

    def test_plain_key_still_detected(self):
        """Sanity baseline: plain key is detected."""
        result = self._guard().scan(OPENAI_KEY, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT


# --- PII detection through JSON escapes ---


class TestPIIJsonEscape:
    """PIIScanner with normalize=True catches \\uXXXX-escaped PII."""

    def _guard(self):
        return Guard(output_scanners=[PIIScanner()])

    def test_email_at_escaped(self):
        """@ sign escaped: test\\u0040example.com"""
        escaped = "test" + _u("@") + "example.com"
        result = self._guard().scan(escaped, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT

    def test_email_fully_escaped(self):
        """Every character of the email is \\uXXXX-escaped."""
        fully = _escape_all(EMAIL)
        result = self._guard().scan(fully, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT

    def test_ssn_partially_escaped(self):
        """Some digits of the SSN escaped."""
        # Escape '1', '2', '3' but leave dashes and remaining digits plain.
        escaped = _u("1") + _u("2") + _u("3") + "-45-6789"
        result = self._guard().scan(escaped, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT

    def test_plain_email_still_detected(self):
        """Sanity baseline: plain email."""
        result = self._guard().scan(EMAIL, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT

    def test_plain_ssn_still_detected(self):
        """Sanity baseline: plain SSN."""
        result = self._guard().scan(SSN, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT


# --- inside a JSON document structure ---


class TestJsonDocumentStructure:
    def test_escaped_secret_in_json_doc(self):
        """Escaped secret inside a JSON-like string value."""
        escaped_key = _escape_all(OPENAI_KEY)
        doc = '{"api_key": "' + escaped_key + '"}'
        guard = Guard(output_scanners=[SecretScanner(action=Action.REDACT)])
        result = guard.scan(doc, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT
        assert OPENAI_KEY not in (result.text or "")

    def test_escaped_pii_in_json_doc(self):
        """Escaped email inside a JSON-like string value."""
        escaped_email = _escape_all(EMAIL)
        doc = '{"email": "' + escaped_email + '"}'
        guard = Guard(output_scanners=[PIIScanner()])
        result = guard.scan(doc, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT
        assert EMAIL not in (result.text or "")


# --- offset tracking ---


class TestOffsetTracking:
    """Redaction edits map to the ORIGINAL (escaped) text, not the decoded view."""

    def test_redaction_spans_cover_escaped_chars(self):
        prefix = "safe preamble "
        escaped_key = _escape_all(OPENAI_KEY)
        text = prefix + escaped_key + " trailing"
        guard = Guard(output_scanners=[SecretScanner(action=Action.REDACT)])
        result = guard.scan(text, stage=Stage.OUTPUT)
        assert result.action == Action.REDACT
        # The redacted text must still have the preamble and trailing parts
        redacted = result.text
        assert redacted is not None
        assert redacted.startswith("safe preamble ")
        assert "trailing" in redacted
        # The secret itself must be gone
        assert OPENAI_KEY not in redacted
        assert escaped_key not in redacted
