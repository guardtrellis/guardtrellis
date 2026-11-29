"""Small, deterministic format detectors. These are not semantic safety classifiers."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Sequence
from itertools import chain
from typing import Literal

from ._connection_strings import ConnectionStringLimitError, find_connection_strings
from ._pii_checksums import aadhaar_ok, card_ok, iban_ok
from ._secret_formats import (
    find_assignments,
    find_encoded,
    find_prefixed,
    needs_view,
    normalized_view,
)
from ._stripe_keys import StripeKeyLimitError, find_stripe_keys
from .detectors.profiles import (
    DEFAULT_PII_FORMATS,
    LEGACY,
    LEGACY_PII_FORMATS,
    Profile,
    check_profile,
)
from .guard import MAX_FINDINGS
from .models import Action, Check, Edit, Finding, Stage


def _validate_action(action: Action) -> None:
    if not isinstance(action, Action) or action not in (Action.WARN, Action.REDACT, Action.BLOCK):
        raise ValueError("Detector action must be WARN, REDACT, or BLOCK")


def _decision(findings: Iterable[Finding], action: Action, replacement: str) -> Check:
    collected = []
    for finding in findings:
        collected.append(finding)
        if len(collected) > MAX_FINDINGS:
            return Check(Action.ERROR, (Finding("finding_limit_exceeded"),))
    if not collected:
        return Check()
    ordered = tuple(sorted(collected, key=lambda item: (item.start or 0, item.end or 0, item.code)))
    edits: list[Edit] = []
    if action == Action.REDACT:
        for item in ordered:
            assert item.start is not None and item.end is not None
            if edits and item.start < edits[-1].end:
                previous = edits.pop()
                edits.append(Edit(previous.start, max(previous.end, item.end), replacement))
            else:
                edits.append(Edit(item.start, item.end, replacement))
    return Check(action, ordered, tuple(edits))


_PHONE_START = re.compile(r"(?<![\w+])\+[1-9]")


def _formatted_phone_end(text: str, start: int) -> int | None:
    """Read whole ASCII groups without normalizing text or accepting a shorter prefix."""
    cursor, digits, parentheses = start + 1, 0, False
    size = len(text)
    while cursor < size:
        parenthesized = text[cursor] == "("
        if parenthesized:
            if parentheses:
                return None
            parentheses = True
            cursor += 1
        group_start = cursor
        while cursor < size and "0" <= text[cursor] <= "9":
            digits += 1
            if digits > 15:
                return None
            cursor += 1
        if cursor == group_start:
            return None
        if parenthesized:
            if cursor == size or text[cursor] != ")":
                return None
            cursor += 1
        end = cursor
        if cursor < size and text[cursor] == " ":
            # Spaces before prose are outside the match. Multiple spaces between
            # numeric groups invalidate the candidate instead of shortening it.
            while cursor < size and text[cursor] == " ":
                cursor += 1
            if cursor < size and (text[cursor].isdecimal() or text[cursor] in "(-"):
                if cursor != end + 1:
                    return None
                continue
            return end if digits >= 8 else None
        if cursor < size and text[cursor] == "-":
            cursor += 1
            continue
        if cursor < size:
            following = text[cursor]
            if following.isalnum() or following in "_+(":
                return None
            # Preserve a prose wrapper, but do not accept unmatched internal ')'.
            if following == ")" and (start == 0 or text[start - 1] != "("):
                return None
            if following == "." and cursor + 1 < size and text[cursor + 1].isdecimal():
                return None
        return end if digits >= 8 else None
    return None


class PIIScanner:
    """ASCII email, international +phone (8-15 digits), US SSN, payment card and IBAN shapes.

    Card numbers must pass Luhn and a known issuer prefix; IBANs must pass ISO 13616
    mod-97 with the country's length. Aadhaar (Verhoeff), Indian PAN and Indian mobile
    shapes are opt-in through ``formats``. Phone formatting is opt-in; the default
    accepts only contiguous digits. This does not identify people, validate issuance,
    or cover all PII formats.
    """

    name = "pii"
    _patterns = {
        "email": re.compile(
            r"(?<![\w.!#$%&'*+/=?^`{|}~@-])"
            r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]"
            r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{0,63}"
            r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}"
            r"[A-Za-z]{2,63}(?![\w@-])"
        ),
        "phone": re.compile(r"(?<![\w+])\+[1-9][0-9]{7,14}(?!\w)"),
        "ssn": re.compile(
            r"(?<!\w)(?!000|666|9[0-9]{2})[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?!\w)"
        ),
        "card": re.compile(
            r"(?<![\w+\-.])(?:[0-9]{4}(?P<sep>[ \-]?)[0-9]{4}(?P=sep)[0-9]{4}(?P=sep)[0-9]{1,7}"
            r"|3[47][0-9]{2}(?P<asep>[ \-]?)[0-9]{6}(?P=asep)[0-9]{5})(?![\w\-]|\.[0-9])",
            re.ASCII,
        ),
        "iban": re.compile(
            r"(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?"
            r"(?![A-Za-z0-9])",
            re.ASCII,
        ),
        "aadhaar": re.compile(
            r"(?<![\w+\-.])[2-9][0-9]{3}(?P<sep>[ \-]?)[0-9]{4}(?P=sep)[0-9]{4}(?![\w\-]|\.[0-9])",
            re.ASCII,
        ),
        "pan": re.compile(
            r"(?<![A-Za-z0-9])[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z](?![A-Za-z0-9])", re.ASCII
        ),
        "in_mobile": re.compile(
            r"(?<![\w+\-.])[6-9][0-9]{4}[ \-]?[0-9]{5}(?![\w\-]|\.[0-9])", re.ASCII
        ),
    }
    _validators = {"card": card_ok, "iban": iban_ok, "aadhaar": aadhaar_ok}

    def __init__(
        self,
        *,
        formats: Sequence[str] | None = None,
        action: Action = Action.REDACT,
        phone_mode: Literal["contiguous", "formatted"] = "contiguous",
        profile: Profile = "default",
    ):
        _validate_action(action)
        legacy = check_profile(profile) == LEGACY
        if formats is None:
            formats = LEGACY_PII_FORMATS if legacy else DEFAULT_PII_FORMATS
        supported = LEGACY_PII_FORMATS if legacy else self._patterns
        if not formats or any(name not in supported for name in formats):
            raise ValueError("Unsupported or empty PII format selection")
        if not isinstance(phone_mode, str) or phone_mode not in ("contiguous", "formatted"):
            raise ValueError("phone_mode must be contiguous or formatted")
        self._formats = tuple(dict.fromkeys(formats))
        self.action = action
        self._phone_mode = phone_mode
        self.profile = profile

    def _find(self, text: str) -> Iterable[Finding]:
        for name in self._formats:
            if name == "phone" and self._phone_mode == "formatted":
                for match in _PHONE_START.finditer(text):
                    end = _formatted_phone_end(text, match.start())
                    if end is not None:
                        yield Finding("pii_phone", match.start(), end)
            else:
                valid = self._validators.get(name)
                for match in self._patterns[name].finditer(text):
                    if valid is None or valid(match.group()):
                        yield Finding(f"pii_{name}", match.start(), match.end())

    def scan(self, text: str, *, stage: Stage) -> Check:
        return _decision(self._find(text), self.action, "[PII]")


class SecretScanner:
    """Vendor-prefixed token signatures, private-key envelopes and opt-in families.

    Defaults: GitHub, AWS key IDs, PEM private keys and the prefixed formats in
    ``_secret_formats.PREFIXED`` (OpenAI, Anthropic, Slack, Google, GitLab, npm, PyPI,
    SendGrid, Twilio, Telegram, Hugging Face, DigitalOcean, Shopify, JWT, Azure storage).
    With ``normalize`` (default) the same signatures are also matched after NFKC folding,
    removal of Unicode format characters and JSON ``\\uXXXX`` decoding, and inside
    bounded base64 runs; spans always refer to the original text.
    Opt-in: ``connection_strings`` (PostgreSQL/MongoDB), ``extended_uris``
    (MySQL/MariaDB/Redis/AMQP), ``stripe_keys`` and ``credential_assignments``
    (keyword-anchored values such as ``password=`` or ``Authorization: Bearer``).
    """

    name = "secrets"
    _patterns = {
        "github_classic": re.compile(r"(?<!\w)gh[pousr]_[A-Za-z0-9]{36}(?!\w)"),
        "github_fine_grained": re.compile(r"(?<!\w)github_pat_[A-Za-z0-9_]{82}(?!\w)"),
        "aws_access_key_id": re.compile(r"(?<!\w)(?:AKIA|ASIA)[A-Z0-9]{16}(?!\w)"),
    }
    _pem = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----")

    def __init__(
        self,
        *,
        action: Action = Action.BLOCK,
        connection_strings: bool = False,
        stripe_keys: bool = False,
        extended_uris: bool = False,
        credential_assignments: bool = False,
        normalize: bool | None = None,
        profile: Profile = "default",
    ):
        _validate_action(action)
        legacy = check_profile(profile) == LEGACY
        if normalize is None:
            normalize = not legacy
        for flag_name, flag in (
            ("connection_strings", connection_strings),
            ("stripe_keys", stripe_keys),
            ("extended_uris", extended_uris),
            ("credential_assignments", credential_assignments),
            ("normalize", normalize),
        ):
            if type(flag) is not bool:
                raise ValueError(f"{flag_name} must be a boolean")
        if legacy and (extended_uris or credential_assignments or normalize):
            raise ValueError("The legacy-0.2 profile has only the 0.2.1 detectors")
        if (connection_strings or extended_uris) and action != Action.BLOCK:
            raise ValueError("Connection-string detection requires BLOCK")
        self.action = action
        self._connection_strings = connection_strings
        self._extended_uris = extended_uris
        self._stripe_keys = stripe_keys
        self._assignments = credential_assignments
        self._normalize = normalize
        self._legacy = legacy
        self.profile = profile

    def _legacy_find(self, text: str) -> Iterable[Finding]:
        # The 0.2.1 detectors, unchanged: no prefixed formats, views or envelope bound.
        for name, pattern in self._patterns.items():
            for match in pattern.finditer(text):
                yield Finding(f"secret_{name}", match.start(), match.end())
        for match in self._pem.finditer(text):
            footer = f"-----END {match.group(1)}-----"
            end = text.find(footer, match.end())
            # An incomplete envelope is conservatively covered through end of input.
            yield Finding(
                "secret_private_key", match.start(), len(text) if end < 0 else end + len(footer)
            )

    def _direct(self, text: str) -> Iterable[Finding]:
        for name, pattern in self._patterns.items():
            for match in pattern.finditer(text):
                yield Finding(f"secret_{name}", match.start(), match.end())
        for match in self._pem.finditer(text):
            footer = f"-----END {match.group(1)}-----"
            end = text.find(footer, match.end())
            # An incomplete envelope is conservatively covered through end of input.
            yield Finding(
                "secret_private_key", match.start(), len(text) if end < 0 else end + len(footer)
            )
        yield from find_prefixed(text)
        if self._assignments:
            yield from find_assignments(text)

    def _find(self, text: str) -> Iterable[Finding]:
        if self._legacy:
            yield from self._legacy_find(text)
            return
        seen: set[tuple[str, int | None, int | None]] = set()

        def fresh(finding: Finding) -> bool:
            key = (finding.code, finding.start, finding.end)
            if key in seen:
                return False
            seen.add(key)
            return True

        for finding in self._direct(text):
            if fresh(finding):
                yield finding
        if not self._normalize:
            return
        if needs_view(text):
            view = normalized_view(text)
            if view.text != text:
                for finding in self._direct(view.text):
                    assert finding.start is not None and finding.end is not None
                    start, end = view.span(finding.start, finding.end)
                    mapped = Finding(finding.code, start, end)
                    if fresh(mapped):
                        yield mapped
        for finding in find_encoded(text, legacy=self._patterns):
            if fresh(finding):
                yield finding

    def scan(self, text: str, *, stage: Stage) -> Check:
        uris = self._connection_strings or self._extended_uris
        if not uris and not self._stripe_keys:
            return _decision(self._find(text), self.action, "[SECRET]")
        if uris and self.action is not Action.BLOCK:
            return Check(Action.ERROR, (Finding("connection_string_configuration_error"),))
        try:
            # Complete selected preflights before legacy matches or the shared cap can win.
            uri_findings: tuple[Finding, ...] = ()
            if self._connection_strings:
                uri_findings += tuple(find_connection_strings(text))
            if self._extended_uris:
                uri_findings += tuple(find_connection_strings(text, extended=True))
            stripe_findings = tuple(find_stripe_keys(text)) if self._stripe_keys else ()
            action = Action.BLOCK if uris else self.action
            return _decision(
                chain(uri_findings, self._find(text), stripe_findings), action, "[SECRET]"
            )
        except ConnectionStringLimitError:
            return Check(Action.ERROR, (Finding("connection_string_limit_exceeded"),))
        except StripeKeyLimitError:
            return Check(Action.ERROR, (Finding("stripe_key_limit_exceeded"),))
        except Exception:
            return Check(Action.ERROR, (Finding("scanner_error"),))


class InvisibleScanner:
    """Flag Unicode Cc/Cf except tab, CR, and LF; warning is the non-destructive default."""

    name = "invisible"

    def __init__(self, *, action: Action = Action.WARN):
        _validate_action(action)
        self.action = action

    def scan(self, text: str, *, stage: Stage) -> Check:
        findings = (
            Finding("invisible_control", index, index + 1)
            for index, char in enumerate(text)
            if char not in "\t\r\n" and unicodedata.category(char) in ("Cc", "Cf")
        )
        return _decision(findings, self.action, "")


class LiteralScanner:
    """Substring policies with exact or ASCII-insensitive matching; no arbitrary regex."""

    name = "literal"
    _lower = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

    def __init__(
        self,
        literals: Sequence[str],
        *,
        action: Action = Action.BLOCK,
        case_sensitive: bool = True,
    ):
        _validate_action(action)
        if isinstance(literals, str) or not 1 <= len(literals) <= 128:
            raise ValueError("Supply between 1 and 128 literal strings")
        if any(not isinstance(item, str) or not 1 <= len(item) <= 1024 for item in literals):
            raise ValueError("Each literal must contain between 1 and 1024 characters")
        self._literals = tuple(dict.fromkeys(literals))
        self.action = action
        self.case_sensitive = case_sensitive

    def _find(self, text: str) -> Iterable[Finding]:
        haystack = text if self.case_sensitive else text.translate(self._lower)
        for literal in self._literals:
            needle = literal if self.case_sensitive else literal.translate(self._lower)
            start = haystack.find(needle)
            while start >= 0:
                yield Finding("literal_match", start, start + len(literal))
                start = haystack.find(needle, start + 1)

    def scan(self, text: str, *, stage: Stage) -> Check:
        return _decision(self._find(text), self.action, "[REDACTED]")
