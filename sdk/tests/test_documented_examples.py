"""Documented examples are matched exactly; decoration never hides a real credential.

Credential-shaped values are generated at run time from a fixed seed.
"""

from __future__ import annotations

import base64
import json
import random
import string

import pytest

from guardtrellis import Action, Guard, SecretScanner, Stage
from guardtrellis.detectors import allowlist

AN = string.ascii_letters + string.digits
URL = AN + "-_"
HEX = "0123456789abcdef"
RNG = random.Random(20261129)


def _r(n: int, alphabet: str = AN) -> str:
    return "".join(RNG.choice(alphabet) for _ in range(n))


def _jwt() -> str:
    def part(obj: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return part({"alg": "HS256"}) + "." + part({"sub": _r(8)}) + "." + _r(43, URL)


# (id, real value, scanner options). Each value is the variable-length kind the old
# allowlist could be fooled with.
REAL = [
    ("openai", "sk-proj-" + _r(48, URL) + "T3BlbkFJ" + _r(48, URL), {}),
    ("anthropic", "sk-ant-api03-" + _r(93, URL) + "AA", {}),
    ("slack_token", f"xoxb-{_r(11, string.digits)}-{_r(13, string.digits)}-{_r(24)}", {}),
    (
        "slack_webhook",
        f"https://hooks.slack.com/services/T{_r(8, AN.upper())}/B{_r(10, AN.upper())}/{_r(24)}",
        {},
    ),
    ("gitlab", "glpat-" + _r(20, URL), {}),
    ("stripe", "sk_live_" + _r(99), {"stripe_keys": True}),
    ("jwt", _jwt(), {}),
]
DECORATIONS = ["EXAMPLE", "-EXAMPLE", "_EXAMPLE", "xxxxxxxx", "_xxxxxxxx", "XXXXXXXXXX"]


def _redact(text: str, **options: object) -> str | None:
    scanner = SecretScanner(action=Action.REDACT, weak_action=Action.REDACT, **options)  # type: ignore[arg-type]
    return Guard(input_scanners=[scanner]).scan(text).text


@pytest.mark.parametrize("decoration", DECORATIONS)
@pytest.mark.parametrize(
    ("name", "value", "options"),
    [pytest.param(n, v, opts, id=n) for n, v, opts in REAL if n != "stripe"],
)
def test_a_real_token_with_example_or_x_appended_is_still_redacted(
    name, value, options, decoration
):
    text = f"KEY={value}{decoration} end"
    redacted = _redact(text, **options)
    assert redacted is not None and value not in redacted, name


@pytest.mark.parametrize("decoration", DECORATIONS)
def test_stripe_suffixes_follow_the_default_and_opt_in_boundaries(decoration):
    value = next(v for n, v, _ in REAL if n == "stripe")
    text = f"KEY={value}{decoration} end"
    masked = "KEY=[SECRET] end"
    # The default live-key detector ends at a hyphen. The frozen opt-in detector
    # reads the whole candidate instead. Unchanged text records a known miss.
    default, opt_in = {
        "-EXAMPLE": ("KEY=[SECRET]-EXAMPLE end", text),
        "_EXAMPLE": (text, text),
        "_xxxxxxxx": (text, text),
    }.get(decoration, (masked, masked))
    for profile, enabled, expected in (
        ("default", False, default),
        ("default", True, opt_in),
        ("legacy-0.2", True, opt_in),
    ):
        for action in (Action.BLOCK, Action.REDACT):
            scanner = SecretScanner(profile=profile, stripe_keys=enabled, action=action)
            result = Guard(input_scanners=[scanner]).scan(text)
            if expected == text:
                assert result.action == Action.ALLOW
                assert not result.findings
                assert result.text == text
            else:
                assert result.action == action
                assert [f.code for f in result.findings] == ["secret_stripe_secret_live"]
                assert result.text == (None if action == Action.BLOCK else expected)


@pytest.mark.parametrize("decoration", ["EXAMPLE ", "xxxxxxxx ", "EXAMPLE=", "xxxxxxxx:"])
@pytest.mark.parametrize(("name", "value", "options"), REAL, ids=[r[0] for r in REAL])
def test_a_real_token_with_example_or_x_prepended_is_still_redacted(
    name, value, options, decoration
):
    text = f"KEY {decoration}{value} end"
    redacted = _redact(text, **options)
    assert redacted is not None and value not in redacted, name


@pytest.mark.parametrize(
    "template",
    [
        'DB_PASSWORD="{}EXAMPLE"',
        'DB_PASSWORD="EXAMPLE{}"',
        'DB_PASSWORD="{}xxxxxxxx"',
        'DB_PASSWORD="xxxxxxxx{}"',
        "api_key: example{}",
        "secret = test{}",
        "password=your_{}",
        "password=${}",
    ],
)
def test_a_real_password_with_a_placeholder_word_attached_is_still_found(template):
    value = _r(14)
    text = template.format(value)
    check = SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT)
    assert check.action == Action.WARN, text
    redacted = _redact(text, credential_assignments=True)
    assert redacted is not None and value not in redacted


@pytest.mark.parametrize(
    "value",
    [
        "${DB_PASSWORD}",
        "$DB_PASSWORD",
        "<your-api-key>",
        "{{vault_password}}",
        "%(password)s",
        "changeme",
        "your_api_key_here",
        "********",
        "xxxxxxxxxxxx",
        "placeholder",
    ],
)
def test_whole_value_placeholders_are_still_skipped(value):
    text = f"password={value}"
    assert SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT).action == (
        Action.ALLOW
    )


# --- What still counts as a documented example ------------------------------------------

AWS_EXAMPLE_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
AWS_EXAMPLE_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY"


@pytest.mark.parametrize(
    ("text", "options"),
    [
        (f"aws_access_key_id = {AWS_EXAMPLE_ID}", {}),
        (f"aws_secret_access_key = {AWS_EXAMPLE_SECRET}", {"credential_assignments": True}),
        ("export GITHUB_TOKEN=ghp_" + "x" * 36, {}),
        ("token: github_pat_" + "x" * 22 + "_" + "x" * 59, {}),
        ("OPENAI_API_KEY=sk-proj-" + "x" * 48, {}),
        ("GITLAB_TOKEN=glpat-" + "x" * 20, {}),
        ("STRIPE_KEY=sk_live_" + "x" * 24, {"stripe_keys": True}),
    ],
)
def test_published_examples_and_whole_placeholder_tokens_pass(text, options):
    assert SecretScanner(**options).scan(text, stage=Stage.INPUT).action == Action.ALLOW


def test_an_aws_secret_with_the_example_word_but_not_the_published_value_is_found():
    value = _r(30, AN + "/+") + "EXAMPLEKEY"
    assert len(value) == 40
    text = f"aws_secret_access_key = {value}"
    check = SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT)
    assert check.action == Action.WARN


def test_a_token_whose_variable_part_is_only_partly_x_is_found():
    for token in ("ghp_" + "x" * 20 + _r(16), "sk-proj-" + _r(30, URL) + "x" * 18):
        assert SecretScanner().scan(token, stage=Stage.INPUT).action == Action.BLOCK, token


def test_documented_secret_is_exact():
    assert allowlist.documented_secret(AWS_EXAMPLE_ID)
    assert allowlist.documented_secret(AWS_EXAMPLE_SECRET)
    assert not allowlist.documented_secret("AKIA" + _r(9, AN.upper()) + "EXAMPLEX")
    assert not allowlist.documented_secret("sk-proj-" + _r(40, URL) + "EXAMPLE")
    assert not allowlist.documented_secret("glpat-" + _r(20, URL) + "xxxxxxxx")


# --- Nit: a lone surrogate never becomes a scanner error -----------------------------


@pytest.mark.parametrize(
    "value",
    [
        "&#xD800;aB3dE5gH7jK9",
        chr(0xD800) + "aB3dE5gH7jK9",
        "aB3dE5" + chr(0xDFFF) + "gH7jK9",
    ],
    ids=["html-reference", "raw-leading", "raw-inner"],
)
def test_a_lone_surrogate_in_an_assigned_value_is_not_a_scanner_error(value):
    check = SecretScanner(credential_assignments=True).scan(f"password={value}", stage=Stage.INPUT)
    assert check.action != Action.ERROR
    assert all(f.code != "scanner_error" for f in check.findings)


def test_stripe_rejects_a_separator_suffix_whole_as_in_021():
    # The opt-in Stripe detector never accepts a shorter match: a key glued to "-" or "_"
    # and more characters is a malformed candidate (a known limit, known_misses.md).
    value = next(v for n, v, _ in REAL if n == "stripe")
    scanner = SecretScanner(stripe_keys=True)
    assert scanner.scan(f"{value}-EXAMPLE", stage=Stage.INPUT).action == Action.ALLOW
    assert scanner.scan(f"{value}EXAMPLE", stage=Stage.INPUT).action == Action.BLOCK


def test_a_word_glued_in_front_hides_only_tokens_with_a_short_prefix():
    # Token starts need a non-identifier character before them, as in 0.2.1, except for
    # the longest vendor prefixes (sk-proj-, github_pat_...) since the detection boost: a
    # word glued in front of those no longer hides them.
    value = next(v for n, v, _ in REAL if n == "openai")
    assert SecretScanner().scan("EXAMPLE" + value, stage=Stage.INPUT).action == Action.BLOCK
    github = "ghp_" + _r(36)
    assert SecretScanner().scan("EXAMPLE" + github, stage=Stage.INPUT).action == Action.ALLOW


# --- Placeholders found by triaging the real-file corpus (review, item 5) ----------------


def test_slack_documentation_webhook_placeholder_passes_but_decoration_does_not():
    placeholder = "https://hooks.slack.com/services/T00000000/B00000000/" + "X" * 24
    assert SecretScanner().scan(f'"url": "{placeholder}"', stage=Stage.INPUT).action == (
        Action.ALLOW
    )
    fake_token = "https://hooks.slack.com/services/T00000000/B00000000/" + _r(10)
    assert SecretScanner().scan(f"url: {fake_token}", stage=Stage.INPUT).action == Action.ALLOW
    real_ids = f"https://hooks.slack.com/services/T{_r(8, AN.upper())}/B{_r(10, AN.upper())}/"
    for token in ("X" * 24, "X" * 24 + "EXAMPLE"):
        assert SecretScanner().scan(f"url: {real_ids}{token}", stage=Stage.INPUT).action == (
            Action.BLOCK
        )
    real = next(v for n, v, _ in REAL if n == "slack_webhook")
    assert SecretScanner().scan(f"url: {real}", stage=Stage.INPUT).action == Action.BLOCK


@pytest.mark.parametrize(
    "line",
    [
        'header=b"-----BEGIN OPENSSH PRIVATE KEY-----\\n",',
        "MARKER = '-----BEGIN RSA PRIVATE KEY-----\\r\\n'",
        'key_str = "-----BEGIN PRIVATE KEY-----\\n..."',
    ],
)
def test_a_private_key_header_ending_a_literal_after_an_escaped_newline_is_a_marker(line):
    assert SecretScanner().scan(line, stage=Stage.INPUT).action == Action.ALLOW


def test_a_header_with_key_material_after_an_escaped_newline_is_still_a_key():
    body = "\\n".join(_r(64, AN + "+/") for _ in range(3))
    text = 'KEY = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\\n' + body + '\\n"'
    assert SecretScanner().scan(text, stage=Stage.INPUT).action == Action.BLOCK


# --- Re-review of #15, should-fix 1: placeholders around assignments ---------------------


@pytest.mark.parametrize(
    "text",
    [
        'api_key="test-api-key"',
        'api_key="fake-live-key"',
        '"OPENAI_API_KEY": "example-test-key"',
        'api_key="replacement-api-key"',
        'api_key = "replace-with-your-key"',
        'headers["authorization"] = "Bearer fake-client-override"',
        'password="password123"',
        "password='testpassword'",
        'api_key = "changeme123"',
        'password = "dummy_password1"',
        '"hashed_password": "fakehashedsecret2"',
        ":param client_secret: Optional.",
        "api_key: Required, the key for the account.",
        'secret = "my-test-secret"',
        'access_token = "mock_access_token_value"',
        '"export YOUTUBE_API_KEY=your-youtube-api-key-here\\n",',
        '"hashed_password": "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"',
    ],
)
def test_placeholder_families_are_not_reported_as_credentials(text):
    check = SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT)
    assert check.action == Action.ALLOW, (text, [f.code for f in check.findings])


@pytest.mark.parametrize(
    "template",
    [
        'DB_PASSWORD="{}Example"',
        'DB_PASSWORD="eXaMpLe{}"',
        'DB_PASSWORD="EXAMPLE-{}"',
        'DB_PASSWORD="{}-test"',
        'DB_PASSWORD="fake_{}"',
        'DB_PASSWORD="password{}"',
        'api_key = "test-{}-key"',
        "Authorization: Bearer fake-{}",
        '"export API_KEY={}\\n",',
        'hashed_password = "$argon2id$v=19${}"',
    ],
)
def test_a_real_value_inside_placeholder_words_is_still_found(template):
    value = _r(16)
    text = template.format(value)
    check = SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT)
    assert check.action == Action.WARN, text
    redacted = _redact(text, credential_assignments=True)
    assert redacted is not None and value not in redacted


# --- Review 3, nit 1: real shapes the placeholder rule must not skip ------------------


@pytest.mark.parametrize(
    "text",
    [
        'DB_PASSWORD="Xk7#pQ2!"',
        'password = "Summer2024!"',
        'password = "Summer2024."',
        "secret: Hunter2024?",
        'passphrase_password = "correct-horse-battery-staple"',
        'secret = "correct_horse_battery_staple"',
        "password: correct-horse-battery-staple",
        'api_key = "AbcDef-GhiJkl-MnoPqr"',
        'password = "Correct-Horse-Battery-Staple"',
        'password = "CORRECT-HORSE-BATTERY-STAPLE"',
        'password = "Tr0ub4dor-horse"',
        "Authorization: Bearer AbcDefGhiJ-KlmNopQrsT-UvwXyzAbc",
    ],
)
def test_real_passwords_and_passphrases_are_reported(text):
    check = SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT)
    assert check.action == Action.WARN, text
    redacted = _redact(text, credential_assignments=True)
    assert redacted is not None
    value = text.split('"')[1] if '"' in text else text.split()[-1]
    assert value not in redacted


@pytest.mark.parametrize(
    "text",
    [
        # Word phrases with placeholder or credential vocabulary.
        'api_key = "my-dev-key-here"',
        'password = "sample-staging-password"',
        'secret = "todo_rotate_this_secret"',
        'token = "local-dev-token"',
        "password = change-me-please",
        # Code references.
        "password = settings.database.password",
        "password = config.db.passphrase",
        "api_key = OPENAI_API_KEY",
        "password = POSTGRES_PASSWORD_2",
        "secret = clientSecretValue",
        "password = get_password(user)",
        # Two or three plain words are a test value or prose, not a passphrase; an
        # unquoted phrase with more words after it is prose (all seen on the corpus).
        '"api_key": "should-not-propagate",',
        'headers = {"Authorization": "Bearer intentional-override"}',
        'secret = "new_value"',
        "    api_key: Explicitly-provided API key, or None if not set by the caller.",
        "password: generated-by-the-server and stored in the vault",
        # Unquoted snake_case is a variable name in code (seen on the pinned corpus).
        "    api_key=async_provider,",
        "mod.verify_password = cached_func",
    ],
)
def test_word_phrases_with_placeholder_words_and_code_references_are_skipped(text):
    check = SecretScanner(credential_assignments=True).scan(text, stage=Stage.INPUT)
    assert check.action == Action.ALLOW, (text, [f.code for f in check.findings])
