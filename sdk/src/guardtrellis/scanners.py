"""Small, deterministic format detectors. These are not semantic safety classifiers."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Sequence
from itertools import chain
from typing import Any, Literal

from ._connection_strings import ConnectionStringLimitError, find_connection_strings
from ._pii_checksums import aadhaar_ok, card_ok, iban_ok
from ._secret_formats import (
    WEAK_CODES,
    find_encoded,
    find_formats,
    find_joined_literals,
    needs_view,
    private_key_spans,
    shared_view,
)
from ._secret_formats import shared_views as shared_views  # re-exported
from ._stripe_keys import StripeKeyLimitError, find_stripe_keys
from .detectors import pii, secrets
from .detectors.allowlist import documented_pii, documented_secret
from .detectors.lazy import LazyPattern
from .detectors.pii import CARD_CONTEXT as _CARD_CONTEXT
from .detectors.pii import CARD_CONTEXT_AFTER, CARD_CONTEXT_BEFORE
from .detectors.pii import PHONE_START as _PHONE_START
from .detectors.profiles import (
    DEFAULT_PII_FORMATS,
    LEGACY,
    LEGACY_PII_FORMATS,
    Profile,
    check_profile,
)
from .detectors.secrets import MAX_PEM_CHARS as MAX_PEM_CHARS  # re-exported
from .guard import (
    FINDING_LIMIT_EXCEEDED,
    MAX_FINDINGS,
    MAX_MASKED_FINDINGS,
    OVER_CAP,
    capped_findings_enabled,
    uncapped_findings_enabled,
)
from .models import Action, Check, Edit, Finding, Stage


def _validate_action(action: Action) -> None:
    if not isinstance(action, Action) or action not in (Action.WARN, Action.REDACT, Action.BLOCK):
        raise ValueError("Detector action must be WARN, REDACT, or BLOCK")


def _every(findings: Iterable[Finding], action: Action, replacement: str) -> Check:
    """The engine's masking pass (``guard.uncapped_findings``): every finding's span,
    merged per code as they come, at most MAX_MASKED_FINDINGS spans; past that, ERROR
    with ``mask_limit_exceeded``, without reading the rest."""
    spans: list[list[Any]] = []
    latest: dict[str, list[Any]] = {}
    notes: list[Finding] = []
    for finding in findings:
        start, end, code = finding.start, finding.end, finding.code
        if start is None or end is None:
            if finding not in notes:
                notes.append(finding)
            continue
        last = latest.get(code)
        if last is not None and last[0] <= start <= last[1]:
            last[1] = max(last[1], end)
            continue
        if len(spans) == MAX_MASKED_FINDINGS:
            return Check(Action.ERROR, (Finding("mask_limit_exceeded"),))
        latest[code] = [start, end, code]
        spans.append(latest[code])
    merged: list[list[Any]] = []
    for start, end, code in sorted(spans, key=lambda item: (item[2], item[0], item[1])):
        if merged and merged[-1][2] == code and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end, code])
    ordered = tuple(
        Finding(code, start, end) for start, end, code in sorted(merged, key=lambda i: i[:2])
    )
    if not ordered and not notes:
        return Check()
    if not ordered:
        return Check(Action.WARN, tuple(notes))
    edits: list[Edit] = []
    if action == Action.REDACT:
        for item in ordered:
            assert item.start is not None and item.end is not None
            if edits and item.start < edits[-1].end:
                previous = edits.pop()
                edits.append(Edit(previous.start, max(previous.end, item.end), replacement))
            else:
                edits.append(Edit(item.start, item.end, replacement))
    return Check(action, (*ordered, *notes), tuple(edits))


def _decision(findings: Iterable[Finding], action: Action, replacement: str) -> Check:
    if uncapped_findings_enabled():
        return _every(findings, action, replacement)
    collected: list[Finding] = []
    over_cap = False
    for finding in findings:
        if len(collected) == MAX_FINDINGS:
            over_cap = True
            break
        collected.append(finding)
    if over_cap and not capped_findings_enabled():
        return Check(Action.ERROR, (Finding(FINDING_LIMIT_EXCEEDED),))
    if not collected:
        return Check()
    ordered = tuple(sorted(collected, key=lambda item: (item.start or 0, item.end or 0, item.code)))
    if over_cap:
        # The first MAX_FINDINGS findings plus a marker. Unlisted findings cannot be
        # masked, so a redaction past the cap blocks instead of leaking them.
        capped = Action.WARN if action == Action.WARN else Action.BLOCK
        return Check(capped, (*ordered, Finding(OVER_CAP)))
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
    """Attach span-less coverage notes; on their own they warn and change nothing.

    With capped findings on, notes are markers like ``over_cap`` and do not count against
    the cap: every listed finding stays listed (and masked), so nothing is dropped. Past
    the cap, where the rest is unlisted anyway, each note takes the place of the last
    listed finding (A09), so the result keeps its shape: MAX_FINDINGS findings, then the
    marker. With it off (the 0.2.1 default), going past the cap is still an ERROR.
    """
    if not notes or check.action == Action.ERROR:
        return check
    if check.action == Action.ALLOW:
        return Check(Action.WARN, tuple(notes))
    extra = tuple(note for note in notes if note not in check.findings)
    if len(check.findings) + len(extra) > MAX_FINDINGS and not capped_findings_enabled():
        return Check(Action.ERROR, (Finding(FINDING_LIMIT_EXCEEDED),))
    if extra and check.findings[-1] == Finding(OVER_CAP):
        listed = check.findings[: MAX_FINDINGS - len(extra)]
        return Check(check.action, (*listed, *extra, Finding(OVER_CAP)), check.edits)
    return Check(check.action, check.findings + extra, check.edits)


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
    view = shared_view(text)
    if view.text == text:
        return
    for finding in find(view.text):
        if finding.start is None or finding.end is None:
            yield finding
            continue
        start, end = view.span(finding.start, finding.end)
        yield Finding(finding.code, start, end)


# pii.CONTEXT_SHAPES' letters: an ASCII digit 0, an upper-case ASCII letter A, " " or "-" s.
_SHAPE_BYTES = bytes.maketrans(
    b"0123456789 -ABCDEFGHIJKLMNOPQRSTUVWXYZ", b"0" * 10 + b"ss" + b"A" * 26
)


def _starts_word(haystack: str, hints: Sequence[str], word: LazyPattern) -> bool:
    """Whether a hint occurs in ``haystack`` where ``word`` matches: found with str.find,
    which is far cheaper than searching for ``word`` everywhere."""
    for hint in hints:
        position = haystack.find(hint)
        while position >= 0:
            if word.match(haystack, position):
                return True
            position = haystack.find(hint, position + 1)
    return False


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
    Aadhaar (Verhoeff), Indian PAN and Indian mobile shapes are read by default only with
    their own word nearby (``pii.CONTEXT_FORMATS``); selected through ``formats``, their
    bare shapes are. Phone formatting is opt-in; the default accepts only contiguous digits.
    With ``normalize`` (the default profile's default) the same shapes are also matched
    in the normalised view the secret scanner uses; spans refer to the original text.
    This does not identify people, validate issuance, or cover all PII formats.
    """

    # Lists every finding inside guard.uncapped_findings(): the engine's masking pass.
    lists_every_finding = True

    name = "pii"
    _patterns = pii.PATTERNS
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
        selected = formats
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
        # The default selection also reads the context-anchored formats (pii.CONTEXT_FORMATS)
        # it does not select outright.
        self._in_context = (
            tuple(name for name in pii.CONTEXT_FORMATS if name not in formats)
            if selected is None and not legacy
            else ()
        )
        self._formats = tuple(dict.fromkeys(formats))
        self.action = action
        self._phone_mode = phone_mode
        self._normalize = normalize
        self._legacy = legacy
        self.profile = profile

    def _direct(self, text: str) -> Iterable[Finding]:
        for name in self._formats:
            hint = pii.HINTS.get(name)
            if hint is not None and hint not in text:
                continue
            if name == "phone" and self._phone_mode == "formatted":
                for match in _PHONE_START.finditer(text):
                    end = _formatted_phone_end(text, match.start())
                    if end is not None:
                        yield Finding("pii_phone", match.start(), end)
            else:
                valid = self._validators.get(name)
                for match in self._patterns[name].finditer(text):
                    if valid is None or valid(match.group()):
                        if not self._legacy and (
                            documented_pii(name, match.group())
                            or name == "card"
                            and not self._card_in_context(text, match)
                        ):
                            continue
                        yield Finding(f"pii_{name}", match.start(), match.end())
        if not self._in_context:
            return
        # One translate and a find per shape, far cheaper than a format's word searches.
        shape = text.encode("utf-8", "surrogatepass").translate(_SHAPE_BYTES)
        lowered = None
        for name in self._in_context:
            if any(needle in shape for needle in pii.CONTEXT_SHAPES[name]):
                lowered = text.lower() if lowered is None else lowered
                yield from self._near_context(text, name, lowered)

    def _near_context(self, text: str, name: str, lowered: str) -> Iterator[Finding]:
        """A context-anchored format: skipped unless one of its words occurs (a substring
        test, pii.CONTEXT_HINTS), else read as any format and kept with a word nearby."""
        sensitive, insensitive = pii.CONTEXT_HINTS[name]
        context = pii.CONTEXT_FORMATS[name]
        if not _starts_word(text, sensitive, context) and not _starts_word(
            lowered, insensitive, context
        ):
            return
        valid = self._validators.get(name)
        for match in self._patterns[name].finditer(text):
            if valid is not None and not valid(match.group()):
                continue
            start, end = match.span()
            window_start = max(0, start - pii.CONTEXT_FORMAT_BEFORE)
            if context.search(text, window_start, end + pii.CONTEXT_FORMAT_AFTER) is None:
                continue
            if not documented_pii(name, match.group()):
                yield Finding(f"pii_{name}", start, end)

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
    The default pack also reads the opt-in families where their value looks generated
    (``_secret_formats.find_default_pack``): Stripe live keys, connection URIs with a
    generated password, the AWS and Datadog keyword assignments, environment-style
    credential names and Authorization bearer tokens (the last four weak).
    With ``normalize`` (the default profile's default) the same signatures are also
    matched in a normalised view (NFKC, decimal digits of every script, Cyrillic and
    Greek homoglyphs in a mixed word that starts like a token; format, combining and
    control characters and terminal escapes removed; backslash escapes, two levels of
    percent encoding, numeric and ASCII-punctuation named HTML references decoded), in
    adjacent string literals joined, and inside bounded base64, hex and base32 runs;
    spans always refer to the original text. If the encoded pass runs out of budget, a
    span-less ``coverage_partial_encoded`` finding is added.
    Opt-in: ``connection_strings`` (PostgreSQL/MongoDB), ``extended_uris``
    (MySQL/MariaDB/Redis/AMQP), ``stripe_keys`` and ``credential_assignments``
    (keyword-anchored values such as ``password=`` or ``Authorization: Bearer``, weak),
    each replacing its precise default form with the full family.
    Connection strings and Stripe keys refuse inputs over 100,000 characters.
    """

    # Lists every finding inside guard.uncapped_findings(): the engine's masking pass.
    lists_every_finding = True

    name = "secrets"
    _patterns = secrets.CORE
    _pem = secrets.PRIVATE_KEY_HEADER
    # Default-pack families another pass covers (``find_default_pack``'s ``skip``): the
    # engine runs the PostgreSQL/MongoDB URI and Stripe passes apart, in budgeted windows.
    _elsewhere: frozenset[str] = frozenset()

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
        # An opt-in family that is on replaces its precise default form.
        opted = {
            "connection": connection_strings,
            "extended_uris": extended_uris,
            "stripe": stripe_keys,
            "assignments": credential_assignments,
        }
        self._default_skip = self._elsewhere | {name for name, on in opted.items() if on}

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
        for start, end in private_key_spans(text, self._pem):
            yield Finding("secret_private_key", start, end)

    def _direct(self, text: str) -> Iterable[Finding]:
        for name, pattern in self._patterns.items():
            for match in pattern.finditer(text):
                if not documented_secret(match.group()):
                    yield Finding(f"secret_{name}", match.start(), match.end())
        yield from self._private_keys(text)
        yield from find_formats(text, self._default_skip, assignments=self._assignments)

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
                find_joined_literals(text, self._direct),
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
        stripe_findings: tuple[Finding, ...] = ()
        if self._stripe_keys:
            stripe_findings = tuple(
                finding
                for finding in find_stripe_keys(text)
                if not documented_secret(text[finding.start : finding.end])
            )
        notes: list[Finding] = []
        found = _spanned(chain(uri_findings, self._find(text), stripe_findings), notes)
        collected = _decision(found, Action.WARN, "[SECRET]")
        if collected.action == Action.ERROR:
            return collected
        for _ in found:  # past the cap, read on so a pass that stopped early notes it (A09)
            pass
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


def _flagged(text: str) -> set[str]:
    """The characters InvisibleScanner flags in ``text``: Unicode Cc and Cf but tab, CR
    and LF."""
    return {
        char
        for char in set(text)
        if char not in "\t\r\n" and unicodedata.category(char) in ("Cc", "Cf")
    }


def _run_pattern(flagged: set[str]) -> re.Pattern[str]:
    return re.compile("[" + "".join(f"\\U{ord(char):08x}" for char in flagged) + "]+")


def invisible_runs(text: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """The runs of characters InvisibleScanner flags in ``text[start:end]``, in order, as
    spans of ``text``: for the engine to remove them all from a window past the masking
    pass's bound, without a span list."""
    flagged = _flagged(text[start:end])
    if flagged:
        for match in _run_pattern(flagged).finditer(text, start, end):
            yield match.span()


class InvisibleScanner:
    """Flag Unicode Cc/Cf except tab, CR, and LF; warning is the non-destructive default."""

    # Lists every finding inside guard.uncapped_findings(): the engine's masking pass.
    lists_every_finding = True

    name = "invisible"

    def __init__(self, *, action: Action = Action.WARN):
        _validate_action(action)
        self.action = action

    def scan(self, text: str, *, stage: Stage) -> Check:
        # Classify each distinct character once; most text has none to flag.
        flagged = _flagged(text)
        if flagged and uncapped_findings_enabled():
            # The engine's masking pass: one span per run of flagged characters, found by a
            # regular expression, so a million of them are a few spans, not a million.
            run = _run_pattern(flagged)
            runs = (Finding("invisible_control", m.start(), m.end()) for m in run.finditer(text))
            return _decision(runs, self.action, "")
        findings = (
            Finding("invisible_control", index, index + 1)
            for index, char in enumerate(text)
            if char in flagged
        )
        return _decision(findings if flagged else (), self.action, "")


class LiteralScanner:
    """Substring policies with exact or ASCII-insensitive matching; no arbitrary regex."""

    # Lists every finding inside guard.uncapped_findings(): the engine's masking pass.
    lists_every_finding = True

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
