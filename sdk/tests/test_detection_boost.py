"""The detection boost: the default pack's precise forms of the opt-in families, the
context-anchored Indian PII formats, and the disguises the views now see through.

Every credential-shaped value is generated here from a fixed seed. Each rule is tested
both ways: what it catches, and the nearby shapes it must leave alone (the precision the
readiness corpus and the pinned real-file corpus hold it to).
"""

from __future__ import annotations

import base64
import random
import string

import pytest

from guardtrellis import Action, Guard, PIIScanner, SecretScanner, Stage, engine
from guardtrellis._secret_formats import normalized_view

AN = string.ascii_letters + string.digits
UP = string.ascii_uppercase + string.digits
RNG = random.Random(20261204)


def generated(n: int, alphabet: str = AN) -> str:
    """A value with upper and lower case letters and digits, as generators make them."""
    while True:
        value = "".join(RNG.choice(alphabet) for _ in range(n))
        if alphabet != AN or (
            any(c.isupper() for c in value)
            and any(c.islower() for c in value)
            and any(c.isdigit() for c in value)
        ):
            return value


TOKEN = "ghp_" + generated(36)
PASSWORD = generated(16)


def codes(text: str, **options: bool) -> list[str]:
    return [f.code for f in SecretScanner(**options).scan(text, stage=Stage.INPUT).findings]


def spans(text: str) -> list[tuple[str, int | None, int | None]]:
    return [
        (f.code, f.start, f.end) for f in SecretScanner().scan(text, stage=Stage.INPUT).findings
    ]


# --- The default pack ----------------------------------------------------------------------


def test_stripe_live_keys_are_default_and_test_keys_stay_opt_in():
    live, restricted = "sk_live_" + generated(30), "rk_live_" + generated(30)
    assert codes(f"key {live} end") == ["secret_stripe_secret_live"]
    assert codes(f"key {restricted} end") == ["secret_stripe_restricted_live"]
    assert codes("key sk_test_" + generated(30) + " end") == []
    assert codes("ask_live_" + generated(30)) == []  # inside a word
    assert codes("sk_live_" + generated(30) + "_x") == []  # runs on into an identifier
    assert codes("sk_live_" + generated(12)) == []  # shorter than any live key


@pytest.mark.parametrize(
    "scheme,code",
    [
        ("postgresql", "secret_postgresql_uri"),
        ("postgres", "secret_postgresql_uri"),
        ("mongodb+srv", "secret_mongodb_uri"),
        ("MySQL", "secret_mysql_uri"),
        ("mariadb", "secret_mysql_uri"),
        ("rediss", "secret_redis_uri"),
        ("amqps", "secret_amqp_uri"),
        ("postgresql+psycopg2", "secret_postgresql_uri"),  # SQLAlchemy's driver form
    ],
)
def test_connection_uris_with_a_generated_password_are_default(scheme, code):
    uri = f"{scheme}://app:{PASSWORD}@db.internal:5432/prod"
    assert spans(f"url {uri} end") == [(code, 4, 4 + len(uri))]


@pytest.mark.parametrize(
    "password",
    ["pass", "postgres", "password123456", "sup3rs3cretpw", "${DB_PASSWORD}", "x" * 20],
)
def test_connection_uris_with_a_chosen_password_are_left_to_the_opt_in(password):
    uri = f"postgresql://app:{password}@db.internal/prod"
    assert codes(uri) == []
    assert codes(uri, connection_strings=True) == ["secret_postgresql_uri"]


def test_an_opted_in_family_replaces_the_default_form_but_not_for_glued_or_driver_uris():
    plain = f"postgresql://app:{PASSWORD}@db.internal/prod"
    assert codes(plain, connection_strings=True) == ["secret_postgresql_uri"]
    # The frozen opt-in detector never reads a URI glued to a word (W3-1) or one with a
    # driver; the default form does, so opting in loses nothing.
    for uri in (f"word{plain}", plain.replace("postgresql:", "postgresql+asyncpg:")):
        assert codes(uri, connection_strings=True) == ["secret_postgresql_uri"], uri
        assert codes(uri) == ["secret_postgresql_uri"], uri


def test_the_hook_engine_reports_each_uri_and_stripe_key_once():
    mysql = f"mysql://app:{PASSWORD}@db.internal/prod"
    postgres = f"postgresql://app:{PASSWORD}@db.internal/prod"
    glued = f"x{postgres}"
    stripe = "sk_live_" + generated(30)
    text = f"{mysql} {postgres} {stripe} {glued}"
    decision = engine.decide(text, host="claude-code", event="PostToolUse")
    found = sorted((f.code, f.start) for f in decision.findings)
    assert [code for code, _ in found] == [
        "secret_mysql_uri",
        "secret_postgresql_uri",
        "secret_postgresql_uri",
        "secret_stripe_secret_live",
    ]
    assert len(set(found)) == len(found)


@pytest.mark.parametrize(
    "text,code",
    [
        (f"aws_secret_access_key = {generated(40, AN + '+/')}", "secret_aws_secret_access_key"),
        (f"DD_API_KEY={generated(32, '0123456789abcdef')}", "secret_datadog_api_key"),
        (f'DB_PASSWORD="{generated(20)}"', "secret_credential_assignment"),
        (f"export STRIPE_WEBHOOK_SECRET='{generated(24)}'", "secret_credential_assignment"),
        (f"API_TOKEN: {generated(24)}", "secret_credential_assignment"),
        (f"curl -H 'Authorization: Bearer {generated(40)}' x", "secret_bearer_token"),
    ],
)
def test_vendor_and_environment_assignments_are_default_and_weak(text, code):
    check = SecretScanner().scan(text, stage=Stage.INPUT)
    assert [f.code for f in check.findings] == [code]
    assert check.action == Action.WARN  # weak: reported with weak_action


def test_the_secret_key_in_aws_cli_json_is_redacted_in_tool_output():
    # Review 2: what "aws sts assume-role" prints; the key ID alone was caught before.
    secret = generated(40, AN + "+/")
    output = f"""{{
    "Credentials": {{
        "AccessKeyId": "ASIA{generated(16, UP)}",
        "SecretAccessKey": "{secret}",
        "SessionToken": "{generated(300, AN + "+/")}",
        "Expiration": "2026-12-04T18:00:00+00:00"
    }},
    "AssumedRoleUser": {{
        "AssumedRoleId": "AROA{generated(17, UP)}:deploy",
        "Arn": "arn:aws:sts::123456789012:assumed-role/deploy/deploy"
    }}
}}"""
    decision = engine.decide(output, host="claude-code", event="PostToolUse")
    assert "secret_aws_secret_access_key" in [f.code for f in decision.findings]
    assert decision.text is not None and secret not in decision.text
    # AWS's SigV4 test-suite key, in openai's tests/fixtures/bedrock/v1/sigv4.json.
    sigv4 = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
    assert codes(f'"secretAccessKey": "{sigv4}"') == []


@pytest.mark.parametrize(
    "text",
    [
        f"MYPASSWORD={generated(20)}",  # the last part glued to letters
        f"db_PASSWORD={generated(20)}",  # not an environment-style name
        f"DB_PASSWORD={generated(20, string.ascii_lowercase + string.digits)}",  # one case
        f"DB_PASSWORD={generated(12)}",  # too short
        f"GITHUB_TOKEN={TOKEN}",  # the vendor detector's, reported once by it
        "Authorization: Bearer "
        + "eyJ"
        + generated(20)
        + ".eyJ"
        + generated(20)
        + "."
        + generated(20),
    ],
)
def test_assignments_that_are_names_short_or_owned_by_a_vendor_are_not_doubled(text):
    found = codes(text)
    assert "secret_credential_assignment" not in found and "secret_bearer_token" not in found


@pytest.mark.parametrize(
    "value",
    [
        # Review 1, N1: whole values an .env.example holds in place of a secret.
        "YourApiTokenHere123",
        "ChangeMe1234567890",
        "MyServiceAccountToken2",
        "Release-2024-11-Build-Alpha9",
        "replace-with-Token-2024",
        "<YourTokenValue12345>",
        "${SERVICE_TOKEN_V2_Abc123}",
    ],
)
def test_environment_assignments_skip_whole_value_placeholders(value):
    for text in (f"API_TOKEN={value}", f'SECRET_KEY="{value}"', f"export DB_PASSWORD='{value}'"):
        assert codes(text) == [], text


@pytest.mark.parametrize("word", ["xxxxxxxx", "fake_", "-test", "Example", "your"])
def test_a_real_value_next_to_a_placeholder_word_is_still_found(word):
    value = "".join(random.Random(3).choices(AN, k=24))
    for text in (f"API_TOKEN={word}{value}", f"API_TOKEN={value}{word}"):
        assert codes(text) == ["secret_credential_assignment"], text


def test_environment_assignments_still_read_generated_values():
    rng = random.Random(4)  # its own seed: the count below does not depend on test order
    values = []
    shapes = [(n, AN) for n in (16, 20, 24, 32, 48, 64)] + [(n, AN + "-_") for n in (20, 40)]
    for length, alphabet in shapes * 100:
        value = "".join(rng.choice(alphabet) for _ in range(length))
        if all(any(test(c) for c in value) for test in (str.isupper, str.islower, str.isdigit)):
            values.append(value)
    missed = [v for v in values if codes(f"API_TOKEN={v}") != ["secret_credential_assignment"]]
    # The entropy rule sets aside a few short values (2 of 786 here), the words-and-digits
    # rule about 0.1% of random ones (none here).
    assert len(missed) <= 0.01 * len(values)


@pytest.mark.parametrize(
    "alphabet",
    [string.printable, AN + "+/=_-. \n", AN, string.ascii_uppercase + "234567=", "0123456789 -+"],
    ids=["printable", "base64 and separators", "letters and digits", "base32", "digits"],
)
def test_random_text_holds_no_secret(alphabet):
    # Review 1: random_seed_1 #249 of the scan differential went past the 256-finding cap.
    # That text is one 2,497-character fragment repeated 40 times, with eight generated
    # credentials in each copy: 320 findings, against 240 on ad4fc3d, because an
    # Authorization bearer token and an OpenAI key glued to a digit are now read. No
    # detector fires on random text itself.
    rng = random.Random(len(alphabet))
    text = "".join(rng.choice(alphabet) for _ in range(100_000))
    assert codes(text) == []


# --- Context-anchored Indian PII -------------------------------------------------------------


def test_indian_formats_need_their_word_by_default_but_not_when_selected():
    mobile = "98765 43210"
    assert PIIScanner().scan(f"mobile: {mobile}", stage=Stage.INPUT).findings
    assert not PIIScanner().scan(f"id {mobile}", stage=Stage.INPUT).findings
    selected = PIIScanner(formats=["in_mobile"])
    assert selected.scan(f"id {mobile}", stage=Stage.INPUT).findings
    # The word must be whole: "hotel" holds "tel", "spanner" holds "pan" in lower case.
    assert not PIIScanner().scan(f"hotel {mobile}", stage=Stage.INPUT).findings
    assert not PIIScanner().scan("spanner ABCPE1234F", stage=Stage.INPUT).findings
    assert PIIScanner().scan("PAN ABCPE1234F", stage=Stage.INPUT).findings


@pytest.mark.parametrize(
    "name,value",
    [
        ("aadhaar", "234567890123"),
        ("aadhaar", "2345 6789 0123"),
        ("aadhaar", "2345-6789-0123"),
        ("pan", "ABCPE1234F"),
        ("in_mobile", "9876543210"),
        ("in_mobile", "98765 43210"),
        ("in_mobile", "98765-43210"),
    ],
)
def test_a_context_format_match_has_one_of_its_shapes(name, value):
    # The scanner skips a format whose shapes (pii.CONTEXT_SHAPES) the text lacks.
    from guardtrellis import scanners
    from guardtrellis.detectors import pii

    assert pii.PATTERNS[name].fullmatch(value)
    shape = value.encode().translate(scanners._SHAPE_BYTES)
    assert any(needle in shape for needle in pii.CONTEXT_SHAPES[name])


@pytest.mark.parametrize(
    "text",
    [
        # Review 1, S1: numbers next to "number", "call" or "contact" that name no phone.
        "Order number 9876543210 shipped",
        "Build number: 7012345678",
        "Tracking number 8123456789",
        "issue number 9000000001",
        "Call ID 6234567890 completed",
        "serial number 7777777777",
        "contact_id=8800112233&status=ok",
        "The number of rows is 9999999999",
        # Review 2: a spreadsheet cell and a word that only starts like "mob".
        "cell A1 = 9876543210 in the sheet",
        "mobx store 9876543210",
    ],
)
def test_everyday_numbers_are_not_indian_mobiles_under_privacy(text):
    for kind in ("prompt", "tool_args", "tool_output", "tool_error", "file_read_content"):
        decision = engine.decide(text, policy="privacy", kind=kind)
        assert decision.findings == () and decision.text == text, kind
    assert not PIIScanner().scan(text, stage=Stage.INPUT).findings


@pytest.mark.parametrize(
    "text",
    [
        "mobile: 98765 43210",
        "Phone 9876543210",
        "WhatsApp me on 9876543210",
        "cell 98765-43210",
        "contact number 9876543210",
        "Contact No. 98765 43210",
        "SMS 9876543210",
        "cellphone: 98765-43210",
        "call me at 9876543210",
        "my number is 9876543210",
        "reach me at +91 9876543210",
        "0091 9876543210",
        # Review 2: "+91-" before the number, and "Mob".
        "Mobile: +91-9876543210",
        "Mobile No. +91-98765-43210",
        "+91-9876543210",
        "Mob: 9876543210",
        "Mob. 98765 43210",
        "cell: 98765 43210",
    ],
)
def test_words_that_name_a_phone_still_anchor_an_indian_mobile(text):
    found = PIIScanner().scan(text, stage=Stage.INPUT).findings
    assert [f.code for f in found] == ["pii_in_mobile"]


# --- Views ---------------------------------------------------------------------------------


def test_named_references_for_ascii_punctuation_are_decoded_and_others_are_not():
    assert normalized_view("a&lowbar;b&commat;c&period;d").text == "a_b@c.d"
    assert normalized_view("&notanentity; &copy;").text == "&notanentity; &copy;"
    assert codes(TOKEN.replace("_", "&lowbar;")) == ["secret_github_classic"]


def test_percent_encoding_is_decoded_two_levels_and_no_more():
    assert normalized_view("a%255Fb").text == "a_b"
    # Three levels: two are undone ("%2525" is "%"), the third stays as written.
    assert normalized_view("a%25255Fb").text == "a%5Fb"
    assert codes(TOKEN.replace("_", "%25255F")) == []


def test_decimal_digits_of_every_script_read_as_ascii():
    devanagari = "".join(chr(0x0966 + int(d)) for d in "2025550123")
    assert normalized_view(devanagari).text == "2025550123"
    assert normalized_view("①").text == "1"  # circled one: NFKC's own fold


def test_confusables_fold_only_in_mixed_words_that_then_start_like_a_token():
    homoglyph = "ghр" + TOKEN[3:]
    view = normalized_view(f"x {homoglyph} y")
    assert view.text == f"x {TOKEN} y"
    assert spans(f"x {homoglyph} y") == [("secret_github_classic", 2, 2 + len(homoglyph))]
    russian = "расписание ghp"
    assert normalized_view(russian).text == russian  # prose in its own script
    mixed = "cоffee"  # mixes scripts, but its skeleton is no token
    assert normalized_view(mixed).text == mixed


# --- Encoded runs ----------------------------------------------------------------------------


def test_hex_and_base32_runs_that_decode_to_text_are_read():
    line = f"export GITHUB_TOKEN={TOKEN}\n".encode()
    for encoded in (line.hex(), line.hex().upper(), base64.b32encode(line).decode()):
        text = f"value {encoded} end"
        assert spans(text) == [("secret_encoded_github_classic", 6, 6 + len(encoded))]


def test_digests_and_binary_hex_are_not_decoded():
    digest = "".join(RNG.choice("0123456789abcdef") for _ in range(64))
    utf8 = "été ".encode() * 10
    for text in (f"sha256:{digest}", utf8.hex(), bytes(range(40)).hex()):
        assert codes(text) == [], text


# --- Joined literals and glued prefixes ------------------------------------------------------


def test_adjacent_string_literals_are_joined():
    for join in (" + ", "", " ", " +\n    ", "\n    "):
        text = f'token = "{TOKEN[:4]}"{join}"{TOKEN[4:20]}"{join}"{TOKEN[20:]}"'
        start = text.index('"')
        assert spans(text) == [("secret_github_classic", start, len(text))], repr(join)


def test_the_uri_pass_finds_what_default_uri_finditer_would():
    # _uri_matches reads DEFAULT_URI only at each "://" (review 1, N2); a driver of 32
    # characters is the longest the scheme window must reach back over (review 2).
    from guardtrellis._secret_formats import _uri_matches
    from guardtrellis.detectors.secrets import DEFAULT_URI

    rng = random.Random(6)
    parts = ["postgresql", "mysql", "redis", "MongoDB", "+srv", "+" + "a" * 32, "+" + "a" * 33]
    parts += ["://", ":", "@", "/", "u", "pw1Xy9", "_", ".", " ", "h" * 40]
    for _ in range(5000):
        text = "".join(rng.choice(parts) for _ in range(rng.randrange(1, 30)))
        expected = [m.span() for m in DEFAULT_URI.finditer(text)]
        assert [m.span() for m in _uri_matches(text)] == expected


def test_the_chain_patterns_find_what_one_pattern_for_both_quotes_would():
    # LITERAL_CHAINS has one pattern per opening quote, for speed (review 1, N2); the
    # chains must be those of the one pattern, in the same order, never overlapping.
    import re

    from guardtrellis._secret_formats import _chains
    from guardtrellis.detectors import secrets

    literal, join = secrets._LITERAL, secrets._LITERAL_JOIN
    combined = re.compile(literal + r"(?:" + join + literal + r"){1,31}+")
    rng = random.Random(5)
    parts = ['"', "'", '"a"', "'b'", " ", "+", " + ", "\n", "\r\n", "\t", "\\", "x", '""', "''"]
    parts += ['"""', "'x \"y\" z'"]
    for _ in range(5000):
        text = "".join(rng.choice(parts) for _ in range(rng.randrange(1, 40)))
        assert [m.span() for m in _chains(text)] == [m.span() for m in combined.finditer(text)]


def test_literals_that_are_not_adjacent_are_not_joined():
    for text in (
        f'f("{TOKEN[:4]}", "{TOKEN[4:]}")',
        f'"{TOKEN[:4]}" + suffix + "{TOKEN[4:]}"',
        f'"{TOKEN[:4]}" % "{TOKEN[4:]}"',
    ):
        assert codes(text) == [], text


def test_a_token_inside_one_literal_of_a_chain_is_reported_once():
    text = f'"prefix " + "{TOKEN}" + " suffix"'
    assert codes(text) == ["secret_github_classic"]


def test_the_longest_vendor_prefixes_are_read_with_a_word_glued_in_front():
    key = "sk-proj-" + generated(60)
    assert spans(f"value EXAMPLE{key} end") == [("secret_openai_api_key", 6, 13 + len(key))]
    slug = "task-proj-" + "-".join(["implement", "the", "new", "feature", "for", "users"])
    assert codes(slug) == []  # a slug: no upper case, no digits


def test_redaction_removes_every_boosted_disguise():
    disguised = [
        "ghр" + TOKEN[3:],
        f'"{TOKEN[:4]}" + "{TOKEN[4:]}"',
        TOKEN.replace("_", "%255F"),
        "EXAMPLEsk-proj-" + generated(60),
    ]
    guard = Guard(input_scanners=[SecretScanner(action=Action.REDACT)])
    for text in disguised:
        result = guard.scan(f"before {text} after")
        assert result.action == Action.REDACT and text not in (result.text or ""), text
