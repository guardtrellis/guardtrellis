"""Regression tests for the detection review findings (WS1.1, issue #4).

Credential-shaped values are generated at run time, never stored. Escapes are built
with chr() so no file in the repository carries a decodable disguise.
"""

from __future__ import annotations

import base64
import json
import random
import string
import time

import pytest

from guardtrellis import (
    Action,
    Guard,
    PIIScanner,
    SecretScanner,
    Stage,
    _connection_strings,
    _secret_formats,
    _stripe_keys,
)
from guardtrellis import scanners as scanners_module

BACKSLASH, ESC = chr(92), chr(27)
AN = string.ascii_letters + string.digits
HEX = "0123456789abcdef"


def _rng(seed: int = 4) -> random.Random:
    return random.Random(seed)


def _token(seed: int = 4) -> str:
    rng = _rng(seed)
    return "ghp_" + "".join(rng.choice(AN) for _ in range(36))


def _check(text: str, **options: object) -> tuple[Action, list[tuple[str, int | None, int | None]]]:
    check = SecretScanner(**options).scan(text, stage=Stage.INPUT)  # type: ignore[arg-type]
    return check.action, [(f.code, f.start, f.end) for f in check.findings]


def _redacted(text: str, **options: object) -> str | None:
    scanner = SecretScanner(action=Action.REDACT, **options)  # type: ignore[arg-type]
    return Guard(input_scanners=[scanner]).scan(text).text


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


# --- Encoded pass: budget exhaustion is reported, never silent -----------------------


def _decoys(count: int) -> str:
    rng = _rng(9)
    sentences = (
        "release notes for build " + "".join(rng.choice(AN) for _ in range(12))
        for _ in range(count)
    )
    # One run per line behind a key, so no two decoys join into a wrapped block.
    return "\n".join("note: " + _b64(sentence) for sentence in sentences)


def test_encoded_pass_reports_coverage_partial_when_decoys_exhaust_its_budget():
    hidden = _b64("export GITHUB_TOKEN=" + _token())
    text = _decoys(_secret_formats.MAX_ENCODED_CANDIDATES + 5) + "\n" + hidden
    action, findings = _check(text)
    assert action == Action.WARN
    assert findings == [("coverage_partial_encoded", None, None)]


def test_encoded_secret_within_budget_still_blocks_without_a_partial_note():
    hidden = _b64("export GITHUB_TOKEN=" + _token())
    text = _decoys(_secret_formats.MAX_ENCODED_CANDIDATES - 5) + "\n" + hidden
    action, findings = _check(text)
    assert action == Action.BLOCK
    assert [code for code, *_ in findings] == ["secret_encoded_github_classic"]


def test_coverage_note_rides_along_with_real_findings_and_keeps_redaction_exact():
    token = _token()
    text = "token " + token + "\n" + _decoys(_secret_formats.MAX_ENCODED_CANDIDATES + 1)
    check = SecretScanner(action=Action.REDACT).scan(text, stage=Stage.INPUT)
    assert check.action == Action.REDACT
    assert [f.code for f in check.findings] == ["secret_github_classic", "coverage_partial_encoded"]
    result = Guard(input_scanners=[SecretScanner(action=Action.REDACT)]).scan(text)
    assert result.require_text().startswith("token [SECRET]\n")


def test_binary_runs_do_not_spend_the_encoded_budget():
    rng = _rng(3)
    digests = [
        '"integrity": "sha512-'
        + base64.b64encode(bytes(rng.randrange(256) for _ in range(64))).decode()
        + '"'
        for _ in range(2 * _secret_formats.MAX_ENCODED_CANDIDATES)
    ]
    text = "\n".join(digests) + "\n" + _b64("token=" + _token())
    action, findings = _check(text)
    assert action == Action.BLOCK
    assert ("coverage_partial_encoded", None, None) not in findings


# --- Encoded pass: wrapped base64 ------------------------------------------------------


@pytest.mark.parametrize(("width", "indent"), [(76, ""), (64, ""), (76, "    ")])
def test_base64_wrapped_at_a_fixed_width_is_joined_before_decoding(width, indent):
    payload = "config:\n  github: " + _token() + "\n" + "padding line " * 12
    encoded = _b64(payload)
    lines = [encoded[i : i + width] for i in range(0, len(encoded), width)]
    assert len(lines) >= 3
    block = "\n".join(indent + line for line in lines)
    text = "data: |\n" + block + "\nnext: value"
    action, findings = _check(text)
    assert action == Action.BLOCK
    (code, start, end), *_ = findings
    assert code == "secret_encoded_github_classic"
    assert text[start:end].strip() == block.strip()
    redacted = _redacted(text)
    assert redacted is not None and lines[-1] not in redacted and redacted.endswith("next: value")


def _wrapped_payload(*, padded: bool) -> str:
    # base64 pads exactly when the input length is not a multiple of three.
    for suffix in ("", "x", "xy"):
        payload = "config:\n  github: " + _token() + "\n" + "padding line " * 12 + suffix
        encoded = _b64(payload)
        if encoded.endswith("=") is padded and len(encoded) % 76:
            return encoded
    raise AssertionError("unreachable")


def test_a_padded_last_line_joins_even_with_text_after_it_on_the_same_line():
    encoded = _wrapped_payload(padded=True)
    lines = [encoded[i : i + 76] for i in range(0, len(encoded), 76)]
    text = "\n".join(lines) + " end of message"
    redacted = _redacted(text)
    assert redacted == "[SECRET] end of message"


def test_an_unpadded_word_after_a_wrapped_block_is_not_joined():
    encoded = _wrapped_payload(padded=False)
    lines = [encoded[i : i + 76] for i in range(0, len(encoded), 76)]
    text = "\n".join(lines[:-1]) + "\nThanks for reading"
    action, findings = _check(text)
    assert action == Action.BLOCK
    assert text[findings[0][1] : findings[0][2]].endswith(lines[-2])


def test_wrapped_base64_with_a_secret_only_on_a_later_line_is_still_found():
    # Each line decodes on its own to text without the token; only the joined block has it.
    payload = "x" * 50 + " " + _token() + " " + "y" * 50
    encoded = _b64(payload)
    text = "\n".join(encoded[i : i + 76] for i in range(0, len(encoded), 76))
    assert _check(text)[0] == Action.BLOCK


# --- Normalised view: what splits a token ---------------------------------------------


def _split(token: str, separator: str) -> str:
    return token[:10] + separator + token[10:20] + separator + token[20:]


@pytest.mark.parametrize(
    "separator",
    [
        chr(0x0301),  # combining acute accent (Mn)
        chr(0x20DD),  # combining enclosing circle (Me)
        chr(0x00),  # NUL
        chr(0x07),  # BEL
        chr(0x7F),  # DEL
        chr(0x9B),  # C1 control
        ESC + "[31m",  # terminal colour
        ESC + "[1;38;5;196m",  # 256-colour SGR
        ESC + "[0m",
    ],
    ids=["mn", "me", "nul", "bel", "del", "c1", "sgr", "sgr256", "reset"],
)
def test_marks_controls_and_terminal_codes_no_longer_split_tokens(separator):
    token = _token()
    text = "token " + _split(token, separator) + " end"
    action, findings = _check(text)
    assert action == Action.BLOCK
    assert findings[0][0] == "secret_github_classic"
    redacted = _redacted(text)
    assert redacted == "token [SECRET] end"


def test_tag_characters_that_shadow_ascii_are_folded():
    token = _token()
    hidden = "".join(chr(0xE0000 + ord(char)) for char in token)
    assert _redacted("a " + hidden + " b") == "a [SECRET] b"


# --- Normalised view: escape forms and backslash parity -------------------------------


@pytest.mark.parametrize(
    "spelling",
    [
        BACKSLASH + "u005f",
        BACKSLASH + "u005F",
        BACKSLASH + "U0000005f",
        BACKSLASH + "x5f",
        BACKSLASH + "u{5f}",
        "%5F",
        "&#x5f;",
        "&#95;",
    ],
    ids=["json", "json-upper", "python-U", "hex", "es6", "percent", "html-hex", "html-dec"],
)
def test_every_escape_form_the_view_checks_for_is_decoded(spelling):
    token = _token()
    disguised = token.replace("_", spelling)
    assert _secret_formats.needs_view(disguised)
    assert _redacted("t=" + disguised + ";") == "t=[SECRET];"


@pytest.mark.parametrize("backslashes", [1, 2, 3, 4, 8, 9, 16, 33])
def test_a_unicode_escape_is_decoded_however_often_it_was_escaped(backslashes):
    """JSON inside JSON doubles each backslash, so an even run is an escape too (#137)."""
    token = _token()
    text = "t=" + BACKSLASH * backslashes + "u0067" + token[1:] + ";"
    action, _ = _check(text)
    assert action == Action.BLOCK
    masked = _redacted(text)
    assert token[1:] not in masked
    assert masked.endswith("[SECRET];")


@pytest.mark.parametrize("levels", [1, 2, 3, 4])
def test_a_secret_and_an_email_inside_nested_json_are_found(levels):
    secret = "".join(f"{BACKSLASH}u{ord(char):04x}" for char in _token())
    email = f"casey{BACKSLASH}u0040example.com"
    text = f'{{"token": "{secret}", "email": "{email}"}}'
    for _ in range(levels - 1):
        text = json.dumps({"body": text})
    assert _check(text)[0] == Action.BLOCK
    found = PIIScanner().scan(text, stage=Stage.INPUT)
    assert "pii_email" in {finding.code for finding in found.findings}


@pytest.mark.parametrize("escape", ["x67", "U00000067", "u{67}"])
def test_other_escapes_still_track_backslash_parity(escape):
    token = _token()
    for backslashes, decoded in ((1, True), (2, False), (3, True), (4, False)):
        text = BACKSLASH * backslashes + escape + token[1:]
        assert (_check(text)[0] == Action.BLOCK) is decoded


def test_long_backslash_runs_are_read_in_linear_time():
    def cost(size):
        start = time.thread_time()
        _secret_formats.normalized_view(BACKSLASH * size + "u")
        return time.thread_time() - start

    cost(50_000)  # warm the compiled patterns
    small = min(cost(100_000) for _ in range(3))
    large = min(cost(400_000) for _ in range(3))
    assert large < 10 * small + 0.05  # four times the text; quadratic would be sixteen


def test_escapes_outside_unicode_and_lone_backslashes_are_kept_as_written():
    view = _secret_formats.normalized_view("a" + BACKSLASH + "U00110000b" + BACKSLASH + "q")
    assert view.text == "a" + BACKSLASH + "U00110000b" + BACKSLASH + "q"


def test_view_spans_map_back_to_original_offsets():
    text = "x" + chr(0x200B) + "y" + BACKSLASH + "u0041z" + ESC + "[0m!"
    view = _secret_formats.normalized_view(text)
    assert view.text == "xyAz!"
    assert view.span(0, 5) == (0, len(text))
    assert view.span(2, 3) == (3, 9)  # the decoded escape maps to all six characters
    assert view.span(3, 5) == (9, len(text))


# --- JWT and Google API keys warn by default ------------------------------------------


def _jwt() -> str:
    def part(obj: str) -> str:
        return base64.urlsafe_b64encode(obj.encode()).decode().rstrip("=")

    rng = _rng(6)
    return (
        part('{"alg":"HS256","typ":"JWT"}')
        + "."
        + part('{"sub":"' + "".join(rng.choice(AN) for _ in range(8)) + '"}')
        + "."
        + "".join(rng.choice(AN) for _ in range(43))
    )


def _google_key() -> str:
    rng = _rng(7)
    return "AIza" + "".join(rng.choice(AN + "-_") for _ in range(35))


@pytest.mark.parametrize("value", [_jwt(), _google_key()], ids=["jwt", "google"])
def test_weak_formats_warn_by_default_and_follow_weak_action(value):
    text = "Authorization: Bearer " + value
    assert SecretScanner().scan(text, stage=Stage.INPUT).action == Action.WARN
    assert SecretScanner(weak_action=Action.REDACT).scan(text, stage=Stage.INPUT).action == (
        Action.REDACT
    )
    redacted = Guard(input_scanners=[SecretScanner(weak_action=Action.REDACT)]).scan(text)
    assert value not in redacted.require_text()
    # A strong finding in the same text decides the action for both.
    both = SecretScanner().scan(text + " " + _token(), stage=Stage.INPUT)
    assert both.action == Action.BLOCK and len(both.findings) == 2


def test_weak_action_is_validated():
    with pytest.raises(ValueError):
        SecretScanner(weak_action=Action.ALLOW)


# --- Credential assignments: code and prose are not secrets ----------------------------


@pytest.mark.parametrize(
    "text",
    [
        'password = os.environ["DB_PASSWORD"]',
        "password = os.getenv('DB_PASSWORD')",
        "api_key = settings.OPENAI_API_KEY",
        "password: process.env.DB_PASSWORD",
        "secret = getpass.getpass()",
        "api_key = request.headers['X-Api-Key']",
        "token: ${{ secrets.GITHUB_TOKEN }}",
        "API_KEY=API_KEY_VALUE",
        "client_secret: clientSecretValue",
        "pwd=/home/user/projects/app",
        "password=https://vault.example.com/v1/secret",
        "password: required_string_field",
        "secret_key = self.secret_key",
        "password = aaaaaaaaaaaa1",
        "forbearer abcdefghijklmnopqrstuvwxyz0123456789",
        "the bearer of this certificate abcdefghij is",
    ],
)
def test_assignments_skip_code_lookups_placeholders_and_prose(text):
    assert _check(text, credential_assignments=True)[0] == Action.ALLOW


def test_assignments_still_find_literal_values():
    rng = _rng(8)
    value = "".join(rng.choice(AN) for _ in range(20))
    for template in ('DB_PASSWORD="{}"', "SECRET_KEY = '{}'", "Authorization: Bearer {}"):
        text = template.format(value + "".join(rng.choice(AN) for _ in range(20)))
        action, findings = _check(text, credential_assignments=True)
        assert action == Action.WARN, template
        assert findings[0][0].startswith("secret_"), template


# --- Twilio needs context --------------------------------------------------------------


def test_twilio_shape_needs_the_vendor_word_nearby():
    rng = _rng(10)
    value = "SK" + "".join(rng.choice(HEX) for _ in range(32))
    assert _check("build " + value + " done")[0] == Action.ALLOW
    assert _check("TWILIO_API_KEY=" + value)[0] == Action.BLOCK
    assert _check("twilio:\n  api_key: " + value)[0] == Action.BLOCK


# --- PII shares the normalised view ----------------------------------------------------


@pytest.mark.parametrize(
    ("disguised", "expected"),
    [
        ("mira" + BACKSLASH + "u0040corp.io", "[PII]"),
        ("mira@co" + chr(0x200B) + "rp.io", "[PII]"),
        ("mira%40corp.io", "[PII]"),
        ("+1" + chr(0xFF12) + chr(0xFF10) + "25550123", "[PII]"),
    ],
    ids=["json-escape", "zero-width", "percent", "fullwidth-digits"],
)
def test_pii_is_found_through_the_normalised_view(disguised, expected):
    result = Guard(input_scanners=[PIIScanner()]).scan("to: " + disguised + ".")
    assert result.require_text() == "to: " + expected + "."


def test_pii_view_can_be_turned_off():
    text = "mira" + BACKSLASH + "u0040corp.io"
    assert PIIScanner(normalize=False).scan(text, stage=Stage.INPUT).action == Action.ALLOW


# --- Cards: bare digit runs need a payment word -----------------------------------------


def _luhn_complete(prefix: str, length: int, rng: random.Random) -> str:
    body = prefix + "".join(rng.choice(string.digits) for _ in range(length - len(prefix) - 1))
    for check in string.digits:
        candidate = body + check
        total = 0
        for position, char in enumerate(reversed(candidate)):
            value = int(char) * (2 if position % 2 else 1)
            total += value - 9 if value > 9 else value
        if total % 10 == 0:
            return candidate
    raise AssertionError("unreachable")


def test_bare_sixteen_digit_ids_are_not_cards_without_context():
    rng = _rng(11)
    ids = [_luhn_complete("4", 16, rng) for _ in range(500)]
    scanner = PIIScanner(formats=["card"])
    flagged = [i for i in ids if scanner.scan(f"order {i} shipped", stage=Stage.INPUT).findings]
    assert flagged == []


@pytest.mark.parametrize(
    "template",
    ["card={}", "Visa {} exp 12/29", "cc_number: {}", "{} (Mastercard)", "Credit card no. {}"],
)
def test_bare_card_numbers_with_a_payment_word_are_found(template):
    number = _luhn_complete("4", 16, _rng(12))
    result = Guard(input_scanners=[PIIScanner(formats=["card"])]).scan(template.format(number))
    assert number not in result.require_text()


@pytest.mark.parametrize("separator", [" ", "-"])
def test_grouped_card_numbers_need_no_context(separator):
    number = _luhn_complete("4", 16, _rng(13))
    grouped = separator.join(number[i : i + 4] for i in range(0, 16, 4))
    result = Guard(input_scanners=[PIIScanner(formats=["card"])]).scan("ref " + grouped)
    assert result.require_text() == "ref [PII]"


# --- Both scan paths fail closed ---------------------------------------------------------


def test_default_secret_path_turns_an_internal_error_into_an_error_decision(monkeypatch):
    def broken(text: str, *args: object, **kwargs: object):
        raise RuntimeError("boom")

    # find_formats runs find_prefixed and the default pack with one hint check.
    monkeypatch.setattr(scanners_module, "find_formats", broken)
    check = SecretScanner().scan("anything", stage=Stage.INPUT)
    assert check.action == Action.ERROR
    assert [f.code for f in check.findings] == ["scanner_error"]


def test_default_pii_path_turns_an_internal_error_into_an_error_decision(monkeypatch):
    def broken(text: str) -> bool:
        raise RuntimeError("boom")

    monkeypatch.setitem(PIIScanner._validators, "card", broken)
    check = PIIScanner().scan("card 4111 1111 1111 1111", stage=Stage.INPUT)
    assert check.action == Action.ERROR


# --- Private-key envelopes are bounded --------------------------------------------------


def _pem_body(lines: int) -> str:
    rng = _rng(14)
    return "\n".join("".join(rng.choice(AN + "+/") for _ in range(64)) for _ in range(lines))


def test_unterminated_private_key_covers_its_body_not_the_rest_of_the_input():
    text = "x -----BEGIN RSA PRIVATE KEY-----\n" + _pem_body(5) + "\nLw==\nThe rest is prose."
    assert _redacted(text) == "x [SECRET]\nThe rest is prose."


def test_private_key_header_alone_is_still_reported_but_covers_only_itself():
    assert _redacted("a -----BEGIN EC PRIVATE KEY----- b c") == "a [SECRET] b c"


def test_json_escaped_unterminated_key_is_bounded_too():
    body = _pem_body(3).replace("\n", BACKSLASH + "n")
    text = '{"k": "-----BEGIN PRIVATE KEY-----' + BACKSLASH + "n" + body + '", "next": 1}'
    assert _redacted(text) == '{"k": "[SECRET]", "next": 1}'


def test_footer_beyond_the_envelope_limit_is_not_used():
    far = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + _pem_body(1)
        + "\n"
        + "." * (scanners_module.MAX_PEM_CHARS + 10)
    )
    text = far + "-----END RSA PRIVATE KEY----- tail"
    redacted = _redacted(text)
    assert redacted is not None and redacted.endswith("tail") and redacted.startswith("[SECRET]\n.")


# --- Connection strings and Stripe keys: a recorded engine constraint ------------------


@pytest.mark.parametrize(
    ("options", "code"),
    [
        ({"connection_strings": True}, "connection_string_limit_exceeded"),
        ({"extended_uris": True}, "connection_string_limit_exceeded"),
        ({"stripe_keys": True}, "stripe_key_limit_exceeded"),
    ],
)
def test_size_limited_detectors_refuse_input_over_their_engine_limit(options, code):
    limit = _connection_strings.MAX_TEXT_CHARS
    assert limit == _stripe_keys.MAX_TEXT_CHARS == 100_000
    scanner = SecretScanner(**options)
    assert scanner.scan("a" * limit, stage=Stage.INPUT).action == Action.ALLOW
    over = scanner.scan("a" * (limit + 1), stage=Stage.INPUT)
    assert over.action == Action.ERROR and [f.code for f in over.findings] == [code]


# --- The rewritten PII patterns match exactly what their originals matched -------------

_ORIGINAL_PII = {
    "card": (
        r"(?<![\w+\-.])(?:[0-9]{4}(?P<sep>[ \-]?)[0-9]{4}(?P=sep)[0-9]{4}(?P=sep)[0-9]{1,7}"
        r"|3[47][0-9]{2}(?P<asep>[ \-]?)[0-9]{6}(?P=asep)[0-9]{5})(?![\w\-]|\.[0-9])"
    ),
    "iban": (
        r"(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?"
        r"(?![A-Za-z0-9])"
    ),
    "aadhaar": (
        r"(?<![\w+\-.])[2-9][0-9]{3}(?P<sep>[ \-]?)[0-9]{4}(?P=sep)[0-9]{4}(?![\w\-]|\.[0-9])"
    ),
    "pan": r"(?<![A-Za-z0-9])[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z](?![A-Za-z0-9])",
    "in_mobile": r"(?<![\w+\-.])[6-9][0-9]{4}[ \-]?[0-9]{5}(?![\w\-]|\.[0-9])",
}


@pytest.mark.parametrize("name", sorted(_ORIGINAL_PII))
def test_rewritten_pii_patterns_match_like_the_lookbehind_first_originals(name):
    import re

    from guardtrellis.detectors import pii

    original = re.compile(_ORIGINAL_PII[name], re.ASCII)
    rewritten = pii.PATTERNS[name]
    rng = _rng(21)
    alphabet = "0123456789" * 6 + "ABCPFTXZ" * 2 + "ab_+-. x\n" + chr(0xE9)
    for _ in range(4000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 60)))
        assert [m.span() for m in rewritten.finditer(text)] == [
            m.span() for m in original.finditer(text)
        ], repr(text)


# --- Review of #15, nits 2 and 3: the encoded pass ---------------------------------------


def test_the_encoded_pass_ignores_a_private_key_marker_like_the_direct_pass():
    marker = '_PKCS1_MARKER = ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----")'
    assert _check(marker)[0] == Action.ALLOW
    assert _check("blob: " + _b64(marker + "\n"))[0] == Action.ALLOW
    real = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join("".join(_rng(n).choice(AN + "+/") for _ in range(64)) for n in range(4))
        + "\n-----END RSA PRIVATE KEY-----\n"
    )
    assert _check("tls.key: " + _b64(real)) == (
        Action.BLOCK,
        [("secret_encoded_private_key", 9, 9 + len(_b64(real)))],
    )


@pytest.mark.parametrize("prefix", [b"\x00\x01\x02", b"\xff\xfe\x00\x89", bytes(range(30))])
def test_a_short_binary_prefix_does_not_hide_an_encoded_token(prefix):
    payload = prefix + ("export GITHUB_TOKEN=" + _token() + "\n").encode()
    text = "blob: " + base64.b64encode(payload).decode()
    action, findings = _check(text)
    assert action == Action.BLOCK
    assert findings[0][0] == "secret_encoded_github_classic"
