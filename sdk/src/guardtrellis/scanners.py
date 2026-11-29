"""Small, deterministic format detectors. These are not semantic safety classifiers."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from itertools import chain
from typing import Literal

from ._connection_strings import ConnectionStringLimitError, find_connection_strings
from ._pii_checksums import aadhaar_ok, card_ok, iban_ok
from ._secret_formats import (
    WEAK_CODES,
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


def _with_notes(check: Check, notes: Sequence[Finding]) -> Check:
    """Attach span-less coverage notes; on their own they warn and change nothing."""
    if not notes or check.action == Action.ERROR:
        return check
    if check.action == Action.ALLOW:
        return Check(Action.WARN, tuple(notes))
    if len(check.findings) + len(notes) > MAX_FINDINGS:
        return Check(Action.ERROR, (Finding("finding_limit_exceeded"),))
    return Check(check.action, check.findings + tuple(notes), check.edits)


def _spanned(findings: Iterable[Finding], notes: list[Finding]) -> Iterable[Finding]:
    for finding in findings:
        if finding.start is None:
            if finding not in notes:
                notes.append(finding)
        else:
            yield finding


def _unique(findings: Iterable[Finding]) -> Iterable[Finding]:
    seen: set[tuple[str, int | None, int | None]] = set()
    for finding in findings:
        key = (finding.code, finding.start, finding.end)
        if key not in seen:
            seen.add(key)
            yield finding


def _in_view(text: str, find: Callable[[str], Iterable[Finding]]) -> Iterable[Finding]:
    """Findings in the normalised view of text, mapped back to original offsets."""
    if not needs_view(text):
        return
    view = normalized_view(text)
    if view.text == text:
        return
    for finding in find(view.text):
        if finding.start is None or finding.end is None:
            yield finding
            continue
        start, end = view.span(finding.start, finding.end)
        yield Finding(finding.code, start, end)


_PHONE_START = re.compile(r"(?<![\w+])\+[1-9]")
# A bare digit run is a card number only with a payment word nearby; separated groups
# (4111 1111 ..., 3782-822463-...) need none. About 10% of 16-digit IDs starting with 4
# pass Luhn and the issuer table.
_CARD_CONTEXT = re.compile(
    r"(?<![A-Za-z])(?i:card|credit|debit|visa|master\s?card|amex|american\s+express|discover"
    r"|jcb|diners|union\s?pay|rupay|maestro|cc|ccn|cvv|cvc|payment)",
    re.ASCII,
)
CARD_CONTEXT_BEFORE = 32
CARD_CONTEXT_AFTER = 16
# A private-key envelope without its footer covers the base64 body that follows the
# header, never the rest of the input. The footer is searched for this far.
MAX_PEM_CHARS = 16_384
_PEM_BODY = re.compile(
    r"(?:(?:[ \t]|\r?\n|\\[rn])+"
    r"(?:Proc-Type:[^\r\n\\]{0,80}|DEK-Info:[^\r\n\\]{0,120}|[A-Za-z0-9+/=]{16,}"
    r"|[A-Za-z0-9+/=]{1,15}(?=[ \t]*(?:\r?\n|\\[rn]|[\"'`]|$))))*"
)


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

    Card numbers must pass Luhn and a known issuer prefix, and a bare digit run needs a
    payment word nearby; IBANs must pass ISO 13616 mod-97 with the country's length.
    Aadhaar (Verhoeff), Indian PAN and Indian mobile shapes are opt-in through
    ``formats``. Phone formatting is opt-in; the default accepts only contiguous digits.
    With ``normalize`` (the default profile's default) the same shapes are also matched
    in the normalised view the secret scanner uses; spans refer to the original text.
    This does not identify people, validate issuance, or cover all PII formats.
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
        normalize: bool | None = None,
        profile: Profile = "default",
    ):
        _validate_action(action)
        legacy = check_profile(profile) == LEGACY
        if normalize is None:
            normalize = not legacy
        if formats is None:
            formats = LEGACY_PII_FORMATS if legacy else DEFAULT_PII_FORMATS
        supported = LEGACY_PII_FORMATS if legacy else self._patterns
        if not formats or any(name not in supported for name in formats):
            raise ValueError("Unsupported or empty PII format selection")
        if not isinstance(phone_mode, str) or phone_mode not in ("contiguous", "formatted"):
            raise ValueError("phone_mode must be contiguous or formatted")
        if type(normalize) is not bool:
            raise ValueError("normalize must be a boolean")
        if legacy and normalize:
            raise ValueError("The legacy-0.2 profile has only the 0.2.1 detectors")
        self._formats = tuple(dict.fromkeys(formats))
        self.action = action
        self._phone_mode = phone_mode
        self._normalize = normalize
        self._legacy = legacy
        self.profile = profile

    def _direct(self, text: str) -> Iterable[Finding]:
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
                        if name == "card" and not self._card_in_context(text, match):
                            continue
                        yield Finding(f"pii_{name}", match.start(), match.end())

    def _card_in_context(self, text: str, match: re.Match[str]) -> bool:
        if self._legacy or any(char in " -" for char in match.group()):
            return True
        start, end = match.span()
        window = _CARD_CONTEXT.search(
            text, max(0, start - CARD_CONTEXT_BEFORE), end + CARD_CONTEXT_AFTER
        )
        return window is not None

    def _find(self, text: str) -> Iterable[Finding]:
        if not self._normalize:
            return self._direct(text)
        return _unique(chain(self._direct(text), _in_view(text, self._direct)))

    def scan(self, text: str, *, stage: Stage) -> Check:
        if self._legacy:
            return _decision(self._find(text), self.action, "[PII]")
        try:
            return _decision(self._find(text), self.action, "[PII]")
        except Exception:
            return Check(Action.ERROR, (Finding("scanner_error"),))


class SecretScanner:
    """Vendor-prefixed token signatures, private-key envelopes and opt-in families.

    Defaults: GitHub, AWS key IDs, PEM private keys and the prefixed formats in
    ``_secret_formats.PREFIXED`` (OpenAI, Anthropic, Slack, GitLab, npm, PyPI, SendGrid,
    Telegram, Hugging Face, DigitalOcean, Shopify, Azure storage), Twilio API keys with
    the word Twilio nearby, and the weak formats (Google API keys, JWTs), which are
    reported with ``weak_action`` (WARN by default) when nothing stronger is found.
    With ``normalize`` (the default profile's default) the same signatures are also
    matched in a normalised view (NFKC; format, combining and control characters and
    terminal escapes removed; backslash, percent and HTML escapes decoded) and inside
    bounded base64 runs; spans always refer to the original text. If the base64 pass
    runs out of budget, a span-less ``coverage_partial_encoded`` finding is added.
    Opt-in: ``connection_strings`` (PostgreSQL/MongoDB), ``extended_uris``
    (MySQL/MariaDB/Redis/AMQP), ``stripe_keys`` and ``credential_assignments``
    (keyword-anchored values such as ``password=`` or ``Authorization: Bearer``, weak).
    Connection strings and Stripe keys refuse inputs over 100,000 characters.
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
        weak_action: Action = Action.WARN,
        profile: Profile = "default",
    ):
        _validate_action(action)
        _validate_action(weak_action)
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
        if legacy and (
            extended_uris or credential_assignments or normalize or weak_action != Action.WARN
        ):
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
        self.weak_action = weak_action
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

    def _private_keys(self, text: str) -> Iterable[Finding]:
        for match in self._pem.finditer(text):
            footer = f"-----END {match.group(1)}-----"
            limit = min(len(text), match.end() + MAX_PEM_CHARS)
            close = text.find(footer, match.end(), limit + len(footer))
            if close >= 0:
                end = close + len(footer)
            else:
                body = _PEM_BODY.match(text, match.end(), limit)
                end = body.end() if body else match.end()
            yield Finding("secret_private_key", match.start(), end)

    def _direct(self, text: str) -> Iterable[Finding]:
        for name, pattern in self._patterns.items():
            for match in pattern.finditer(text):
                yield Finding(f"secret_{name}", match.start(), match.end())
        yield from self._private_keys(text)
        yield from find_prefixed(text)
        if self._assignments:
            yield from find_assignments(text)

    def _find(self, text: str) -> Iterable[Finding]:
        if self._legacy:
            return self._legacy_find(text)
        if not self._normalize:
            return _unique(self._direct(text))
        return _unique(
            chain(
                self._direct(text),
                _in_view(text, self._direct),
                find_encoded(text, legacy=self._patterns),
            )
        )

    def scan(self, text: str, *, stage: Stage) -> Check:
        if self._legacy:
            return self._legacy_scan(text)
        try:
            return self._scan(text)
        except ConnectionStringLimitError:
            return Check(Action.ERROR, (Finding("connection_string_limit_exceeded"),))
        except StripeKeyLimitError:
            return Check(Action.ERROR, (Finding("stripe_key_limit_exceeded"),))
        except Exception:
            return Check(Action.ERROR, (Finding("scanner_error"),))

    def _scan(self, text: str) -> Check:
        uris = self._connection_strings or self._extended_uris
        if uris and self.action is not Action.BLOCK:
            return Check(Action.ERROR, (Finding("connection_string_configuration_error"),))
        # Complete selected preflights before other matches or the shared cap can win.
        uri_findings: tuple[Finding, ...] = ()
        if self._connection_strings:
            uri_findings += tuple(find_connection_strings(text))
        if self._extended_uris:
            uri_findings += tuple(find_connection_strings(text, extended=True))
        stripe_findings = tuple(find_stripe_keys(text)) if self._stripe_keys else ()
        notes: list[Finding] = []
        found = chain(uri_findings, self._find(text), stripe_findings)
        collected = _decision(_spanned(found, notes), Action.WARN, "[SECRET]")
        if collected.action == Action.ERROR:
            return collected
        if not collected.findings:
            return _with_notes(collected, notes)
        if any(finding.code not in WEAK_CODES for finding in collected.findings):
            action = Action.BLOCK if uris else self.action
        else:
            action = self.weak_action
        return _with_notes(_decision(collected.findings, action, "[SECRET]"), notes)

    def _legacy_scan(self, text: str) -> Check:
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
        # Classify each distinct character once; most text has none to flag.
        flagged = {
            char
            for char in set(text)
            if char not in "\t\r\n" and unicodedata.category(char) in ("Cc", "Cf")
        }
        findings = (
            Finding("invisible_control", index, index + 1)
            for index, char in enumerate(text)
            if char in flagged
        )
        return _decision(findings if flagged else (), self.action, "")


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
