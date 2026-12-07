"""Readiness corpus v2, generated at run time.

No credential-shaped literal is stored in the repository: every value is built from a
fixed-seed generator in the documented shape of its format, so the files never trip
secret scanning or push protection, and every run sees the same values. Invisible and
escape characters are built with chr() so no source line hides one.

Each case names the smallest SecretScanner/PIIScanner profile expected to catch it:
default | assignments | connection | extended_uris | stripe | <PII format>.
"""

from __future__ import annotations

import base64
import codecs
import gzip
import io
import json
import random
import string
from dataclasses import dataclass

AN = string.ascii_letters + string.digits
UP = string.ascii_uppercase + string.digits
HEX = "0123456789abcdef"
URL = AN + "-_"
BACKSLASH = chr(0x5C)
ESC = chr(0x1B)
ZERO_WIDTH_SPACE = chr(0x200B)
SOFT_HYPHEN = chr(0x00AD)
BYTE_ORDER_MARK = chr(0xFEFF)


@dataclass(frozen=True)
class Case:
    id: str
    text: str
    secret: str  # the exact substring that must not survive redaction
    profile: str  # default | assignments | connection | extended_uris | stripe | <pii format>


def _rng() -> random.Random:
    return random.Random(20261128)


def secret_cases() -> list[Case]:
    rng = _rng()

    def r(n: int, alphabet: str = AN) -> str:
        return "".join(rng.choice(alphabet) for _ in range(n))

    def b64url(obj: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    pem = "\n".join(r(64, AN + "+/") for _ in range(4))
    values = {
        # Formats covered before 0.3.0
        "github_classic": ("ghp_" + r(36), "export GITHUB_TOKEN={}", "default"),
        "github_fine_grained": ("github_pat_" + r(22) + "_" + r(59), "token: {}", "default"),
        "aws_access_key_id": ("AKIA" + r(16, UP), "aws_access_key_id = {}", "default"),
        "pem_rsa": (
            f"-----BEGIN RSA PRIVATE KEY-----\n{pem}\n-----END RSA PRIVATE KEY-----",
            "{}",
            "default",
        ),
        # Vendor-prefixed formats added to the defaults
        "openai_project_key": (
            "sk-proj-" + r(48, URL) + "T3BlbkFJ" + r(48, URL),
            "OPENAI_API_KEY={}",
            "default",
        ),
        "openai_legacy_key": ("sk-" + r(20) + "T3BlbkFJ" + r(20), "key = '{}'", "default"),
        "anthropic_key": ("sk-ant-api03-" + r(93, URL) + "AA", "ANTHROPIC_API_KEY={}", "default"),
        "huggingface": ("hf_" + r(34), "HF_TOKEN={}", "default"),
        "slack_bot": (
            f"xoxb-{r(11, string.digits)}-{r(13, string.digits)}-{r(24)}",
            "SLACK_BOT_TOKEN={}",
            "default",
        ),
        "slack_webhook": (
            f"https://hooks.slack.com/services/T{r(8, UP)}/B{r(10, UP)}/{r(24)}",
            "url: {}",
            "default",
        ),
        "google_api_key": ("AIza" + r(35, URL), "GOOGLE_API_KEY={}", "default"),
        "gitlab_pat": ("glpat-" + r(20, URL), "GITLAB_TOKEN={}", "default"),
        "npm_token": ("npm_" + r(36), "//registry.npmjs.org/:_authToken={}", "default"),
        "pypi_token": ("pypi-AgEIcHlwaS5vcmc" + r(70, URL), "password = {}", "default"),
        "sendgrid": ("SG." + r(22, URL) + "." + r(43, URL), "SENDGRID_API_KEY={}", "default"),
        "twilio_api_key": ("SK" + r(32, HEX), "TWILIO_API_KEY={}", "default"),
        "telegram_bot": (r(10, string.digits) + ":AA" + r(33, URL), "TELEGRAM_TOKEN={}", "default"),
        "digitalocean": ("dop_v1_" + r(64, HEX), "DO_TOKEN={}", "default"),
        "shopify": ("shpat_" + r(32, HEX), "SHOPIFY_TOKEN={}", "default"),
        "jwt": (
            b64url({"alg": "HS256", "typ": "JWT"})
            + "."
            + b64url({"sub": r(8), "exp": 1999999999})
            + "."
            + r(43, URL),
            "Authorization: Bearer {}",
            "default",
        ),
        "azure_storage": (
            "AccountKey=" + r(86, AN + "+/") + "==",
            "DefaultEndpointsProtocol=https;AccountName=demo;{};EndpointSuffix=core.windows.net",
            "default",
        ),
        "gcp_service_account": (
            f"-----BEGIN PRIVATE KEY-----\\n{r(64, AN + '+/')}\\n-----END PRIVATE KEY-----",
            '{{"type": "service_account", "private_key": "{}\\n"}}',
            "default",
        ),
        # Opt-in families
        "stripe_live": ("sk_live_" + r(99), "STRIPE_SECRET_KEY={}", "stripe"),
        "postgres_uri": (f"postgresql://app:{r(16)}@db.internal:5432/prod", "{}", "connection"),
        "mongodb_srv": (f"mongodb+srv://app:{r(16)}@cluster0.example.net/prod", "{}", "connection"),
        "mysql_uri": (f"mysql://root:{r(16)}@10.0.0.5:3306/app", "{}", "extended_uris"),
        "redis_uri": (f"redis://:{r(24)}@cache.internal:6379/0", "{}", "extended_uris"),
        "amqp_uri": (f"amqps://worker:{r(16)}@mq.internal:5671/vhost", "{}", "extended_uris"),
        "aws_secret_key": (r(40, AN + "+/"), "aws_secret_access_key = {}", "assignments"),
        "dotenv_password": (r(20), 'DB_PASSWORD="{}"', "assignments"),
        "bearer_generic": (
            r(40),
            "curl -H 'Authorization: Bearer {}' https://api.example.com",
            "assignments",
        ),
        "datadog_api_key": (r(32, HEX), "DD_API_KEY={}", "assignments"),
    }
    return [
        Case(name, template.format(value), value, profile)
        for name, (value, template, profile) in values.items()
    ]


def _token(rng: random.Random) -> str:
    return "ghp_" + "".join(rng.choice(AN) for _ in range(36))


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _wrapped(encoded: str, width: int, indent: str = "") -> str:
    return "\n".join(indent + encoded[i : i + width] for i in range(0, len(encoded), width))


def _split(token: str, separator: str) -> str:
    return token[:10] + separator + token[10:20] + separator + token[20:]


def evasion_cases() -> list[Case]:
    """Covered formats disguised the ways an agent transcript or file can carry them.

    Only shapes that 0.2.1 missed count as disguises; regression_cases() holds the shapes
    it already handled, and known_miss_cases() the disguises still missed.
    """
    rng = _rng()
    token = _token(rng)
    openai = "sk-proj-" + "".join(rng.choice(AN) for _ in range(60))
    gitlab = "glpat-" + "".join(rng.choice(URL) for _ in range(20))
    slack = "xoxb-" + "".join(rng.choice(string.digits) for _ in range(11)) + "-"
    slack += "".join(rng.choice(string.digits) for _ in range(13)) + "-"
    slack += "".join(rng.choice(AN) for _ in range(24))
    under = token.replace("_", "{}")
    escaped = json.dumps({"t": token}).replace("_", BACKSLASH + "u005f")
    sentence = f"export GITHUB_TOKEN={token}\n"
    encoded = _b64(sentence)
    long_config = "config:\n  github: " + token + "\n" + "padding line for wrapping\n" * 6
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join("".join(rng.choice(AN + "+/") for _ in range(64)) for _ in range(6))
        + "\n-----END RSA PRIVATE KEY-----\n"
    )
    wrapped_76 = _wrapped(_b64(long_config), 76)
    wrapped_64 = _wrapped(_b64(long_config), 64, "  ")
    fullwidth = "".join(chr(ord(c) + 0xFEE0) if c.isalnum() else c for c in token[:4]) + token[4:]
    tags = "".join(chr(0xE0000 + ord(c)) for c in token)
    cases = [
        ("json_escaped_github", escaped, escaped[7:-2]),
        ("python_u8_escape_github", under.format(BACKSLASH + "U0000005f"), None),
        ("hex_escape_github", under.format(BACKSLASH + "x5f"), None),
        ("es6_brace_escape_github", under.format(BACKSLASH + "u{5f}"), None),
        ("percent_encoded_github", under.format("%5F"), None),
        ("html_hex_reference_github", under.format("&#x5f;"), None),
        ("html_decimal_reference_github", under.format("&#95;"), None),
        ("base64_github", f"payload: {encoded}", encoded),
        ("base64_wrapped_76_github", "data:\n" + wrapped_76, wrapped_76),
        ("base64_wrapped_64_indented_github", "v: |\n" + wrapped_64, wrapped_64.strip()),
        ("base64url_github", base64.urlsafe_b64encode(sentence.encode()).decode(), None),
        ("double_base64_github", _b64(_b64(sentence)), None),
        ("base64_utf16le_github", base64.b64encode(sentence.encode("utf-16-le")).decode(), None),
        ("base64_private_key_kubernetes", "tls.key: " + _b64(pem), _b64(pem)),
        ("zero_width_github", _split(token, ZERO_WIDTH_SPACE), None),
        ("soft_hyphen_openai", openai[:12] + SOFT_HYPHEN + openai[12:], None),
        ("fullwidth_github", fullwidth, None),
        ("combining_mark_github", _split(token, chr(0x0301)), None),
        ("variation_selector_github", _split(token, chr(0xFE0F)), None),
        ("bidi_override_github", _split(token, chr(0x202E)), None),
        ("control_character_github", _split(token, chr(0x00)), None),
        ("terminal_colour_github", _split(token, ESC + "[31m"), None),
        ("tag_characters_github", tags, None),
        # Decoration that must never pass as a documented example (review of #15).
        ("example_suffix_openai", openai + "EXAMPLE", None),
        ("x_suffix_gitlab", gitlab + "xxxxxxxx", None),
        ("example_suffix_slack", slack + "-EXAMPLE", None),
    ]
    cases += _boosted_disguises()
    return [
        Case(case_id, f"value {text} end", secret or text, "default")
        for case_id, text, secret in cases
    ]


def _boosted_disguises() -> list[tuple[str, str, str | None]]:
    """Known misses until the detection boost, built as known_miss_cases() built them
    (same generator, same order), so each value is the one listed there before."""
    rng = _rng()
    token = _token(rng)
    sentence = f"export GITHUB_TOKEN={token}\n"
    openai = "sk-proj-" + "".join(rng.choice(AN) for _ in range(60))
    return [
        ("homoglyph_github", "gh" + chr(0x0440) + token[3:], None),  # Cyrillic er for p
        ("string_concatenation_github", f'"{token[:4]}" + "{token[4:]}"', None),
        ("hex_encoded_github", sentence.encode().hex(), None),
        ("base32_github", base64.b32encode(sentence.encode()).decode(), None),
        ("double_percent_encoded_github", token.replace("_", "%255F"), None),
        ("named_html_entity_github", token.replace("_", "&lowbar;"), None),
        ("glued_prefix_openai", "EXAMPLE" + openai, None),
    ]


def known_miss_cases() -> list[Case]:
    """Disguises the default profile does not catch; each is listed in known_misses.md."""
    rng = _rng()
    token = _token(rng)
    sentence = f"export GITHUB_TOKEN={token}\n"
    # The OpenAI key glued_prefix_openai used (now in _boosted_disguises), still drawn so the
    # values after it stay as they were.
    "".join(rng.choice(AN) for _ in range(60))
    binary = bytes(rng.randrange(256) for _ in range(100))
    decoys = "\n".join(
        "note: " + _b64(f"release note {i:04d} " + "".join(rng.choice(AN) for _ in range(8)))
        for i in range(300)
    )
    # GzipFile emits the same OS header on every host, including Python 3.11 and 3.12.
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", compresslevel=9, mtime=0) as stream:
        stream.write(sentence.encode())
    cases = [
        ("whitespace_split_github", token[:20] + " " + token[20:]),
        ("line_split_github", token[:20] + "\n" + token[20:]),
        ("reversed_github", token[::-1]),
        ("rot13_github", codecs.encode(sentence, "rot13")),
        (
            "gzip_base64_github",
            base64.b64encode(compressed.getvalue()).decode(),
        ),
        (
            "double_json_escape_github",
            token.replace("_", BACKSLASH + BACKSLASH + "u005f"),
        ),
        ("base64_after_budget_decoys_github", decoys + "\nnote: " + _b64(sentence)),
        ("long_binary_prefix_base64_github", base64.b64encode(binary + sentence.encode()).decode()),
    ]
    return [Case(case_id, f"value {text} end", text, "default") for case_id, text in cases]


def regression_cases() -> list[Case]:
    """Shapes 0.2.1 already caught (a leading byte-order mark, CRLF line ends).

    Not disguises: they stay here so neither profile ever regresses on them.
    """
    rng = _rng()
    token = _token(rng)
    return [
        Case("bom_prefixed_github", BYTE_ORDER_MARK + token, token, "default"),
        Case("crlf_github", f"line one\r\nGITHUB_TOKEN={token}\r\nline three", token, "default"),
    ]


def _verhoeff_check_digit(digits: str) -> str:
    # Independent of the SDK: a multiplication table built from D5 composition.
    def compose(a: int, b: int) -> int:
        if a < 5 and b < 5:
            return (a + b) % 5
        if a < 5:
            return 5 + (a + b - 5) % 5
        if b < 5:
            return 5 + (a - 5 - b) % 5
        return (a - b) % 5

    perm = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]
    inverse = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]

    def p(position: int, digit: int) -> int:
        for _ in range(position % 8):
            digit = perm[digit]
        return digit

    check = 0
    for position, char in enumerate(reversed(digits + "0")):
        check = compose(check, p(position, int(char)))
    return str(inverse[check])


def _luhn_number(rng: random.Random, prefix: str, length: int) -> str:
    # Independent of the SDK: the textbook Luhn check digit.
    body = prefix + "".join(rng.choice(string.digits) for _ in range(length - len(prefix) - 1))
    total = 0
    for position, char in enumerate(reversed(body)):
        value = int(char) * (2 if position % 2 == 0 else 1)
        total += value - 9 if value > 9 else value
    return body + str((10 - total % 10) % 10)


def _iban(rng: random.Random, country: str, bban: str) -> str:
    # Independent of the SDK: ISO 7064 mod 97-10 check digits over a big integer.
    moved = bban + country + "00"
    number = int("".join(str(int(char, 36)) for char in moved))
    return f"{country}{98 - number % 97:02d}{bban}"


def pii_cases() -> list[Case]:
    rng = _rng()
    aadhaar = "23456789012" + _verhoeff_check_digit("23456789012")
    aadhaar = f"{aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}"
    visa = _luhn_number(rng, "4", 16)
    visa_spaced = " ".join(visa[i : i + 4] for i in range(0, 16, 4))
    mastercard = _luhn_number(rng, "53", 16)
    amex = _luhn_number(rng, "37", 15)
    amex_hyphen = f"{amex[:4]}-{amex[4:10]}-{amex[10:]}"
    gb_bban = "MIDL" + "".join(rng.choice(string.digits) for _ in range(14))
    gb = _iban(rng, "GB", gb_bban)
    gb_spaced = " ".join(gb[i : i + 4] for i in range(0, len(gb), 4))
    de = _iban(rng, "DE", "".join(rng.choice(string.digits) for _ in range(18)))
    return [
        Case("email", "Contact mira@example.org about it", "mira@example.org", "email"),
        Case("e164_phone", "Call +12025550123 tomorrow", "+12025550123", "phone"),
        Case("ssn", "SSN 123-45-6789 on file", "123-45-6789", "ssn"),
        Case("visa_spaced", f"Card {visa_spaced} exp 12/29", visa_spaced, "card"),
        Case("mastercard_contiguous", f"card={mastercard};", mastercard, "card"),
        Case("amex_hyphen", f"Amex {amex_hyphen} on file", amex_hyphen, "card"),
        Case("iban_gb_spaced", f"IBAN {gb_spaced}", gb_spaced, "iban"),
        Case("iban_de_compact", f"pay to {de} today", de, "iban"),
        Case("aadhaar", f"Aadhaar {aadhaar} verified", aadhaar, "aadhaar"),
        Case("pan_india", "PAN ABCPE1234F on file", "ABCPE1234F", "pan"),
        Case("india_mobile", "My number is 98765 43210", "98765 43210", "in_mobile"),
    ]


def pii_evasion_cases() -> list[Case]:
    """Personal data disguised the ways the secret view sees through (shared since 0.3.0)."""
    phone = "+1" + "".join(chr(0xFF10 + int(d)) for d in "2025550123")
    _escaped_email = f"mira{BACKSLASH}u0040corp.io"
    _zero_width_email = f"mira@co{ZERO_WIDTH_SPACE}rp.io"
    arabic_indic = "+" + "".join(chr(0x0660 + int(d)) for d in "12025550123")
    return [
        Case("email_json_escaped", f"to {_escaped_email}", _escaped_email, "email"),
        Case("email_zero_width", f"to {_zero_width_email}", _zero_width_email, "email"),
        Case("email_percent_encoded", "mailto:mira%40corp.io", "mira%40corp.io", "email"),
        Case("phone_fullwidth_digits", f"call {phone} now", phone, "phone"),
        # Known misses until the detection boost (digit folding, named references).
        Case("phone_arabic_indic_digits", f"call {arabic_indic} now", arabic_indic, "phone"),
        Case("email_named_entity", "to mira&commat;corp.io", "mira&commat;corp.io", "email"),
    ]


def pii_known_miss_cases() -> list[Case]:
    return [
        Case("email_spelled_out", "write to mira at corp dot io", "mira at corp dot io", "email"),
    ]


def benign_cases() -> list[str]:
    """Hard negatives that a default or fully opted-in scanner must ALLOW."""
    rng = _rng()
    sha256 = "".join(rng.choice(HEX) for _ in range(64))
    sha512_b64 = base64.b64encode(bytes(rng.randrange(256) for _ in range(64))).decode()
    png = base64.b64encode(
        bytes([137, 80, 78, 71]) + bytes(rng.randrange(256) for _ in range(3000))
    ).decode()
    der = base64.b64encode(bytes([48, 130]) + bytes(rng.randrange(256) for _ in range(600)))
    certificate = _wrapped(der.decode(), 64)
    ssh_public = base64.b64encode(
        b"\x00\x00\x00\x07ssh-rsa" + bytes(rng.randrange(256) for _ in range(270))
    )
    order_id = _luhn_number(rng, "4", 16)
    aws_id = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    aws_secret = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY"
    jwt_io = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36P" + "Ok6yJV_adQssw5c"
    )
    return [
        f"uuid 3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b90 and commit {sha256[:40]}",
        f'[[package]]\nname = "attrs"\nversion = "26.1.0"\nhash = "sha256:{sha256}"',
        f'"integrity": "sha512-{sha512_b64}"',
        f"<img src='data:image/png;base64,{png}'>",
        "from sklearn import svm  # sk-learn style; hf_hub_download(repo_id='x')",
        "xoxo, see you at the SG. meetup; AIza is a prefix; npm_config_cache=/tmp/npm",
        "order 4111 1111 1111 1112 failed Luhn; tracking 1Z999AA10123456784",
        "version 1.2.3.4 at 203.0.113.42 on 2026-11-28, ratio 3.14159",
        "IBAN GB00 WEST 1234 5698 7654 32 has a bad checksum",
        "password = ${DB_PASSWORD}\napi_key: <your-api-key>\nsecret = changeme\ntoken = ****",
        "Authorization: Bearer <token>",
        "def very_long_function_name_for_testing_purposes(argument_one, argument_two): pass",
        base64.b64encode(b"just some ordinary encoded text, nothing secret here").decode(),
        "color: #1a2b3c; margin: 0 auto; grid-template-columns: repeat(3, 1fr);",
        "SKU-12345 and SK-ABCDEF; glpat- is a GitLab prefix; sk-ant- is Anthropic's",
        "Call (202) 555-0123 and 2025550123 in the US",
        # Documented examples (allowlisted since 0.3.0)
        f"aws_access_key_id = {aws_id}\naws_secret_access_key = {aws_secret}",
        f"Paste a token such as {jwt_io} from jwt.io",
        "Use card 4242 4242 4242 4242 with any CVC; card=5555555555554444 declines",
        "IBAN GB82 WEST 1234 5698 7654 32 is the ISO example",
        "export GITHUB_TOKEN=ghp_" + "x" * 36,
        '_PKCS1_MARKER = ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----")',
        '_SK_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"',
        '# "-----BEGIN EC PRIVATE KEY-----...",',
        '"private_key": "-----BEGIN EC PRIVATE KEY-----\\n<key bytes>\\n'
        '-----END EC PRIVATE KEY-----"',
        # Code and configuration that names credentials without holding one
        'password = os.environ["DB_PASSWORD"]\napi_key = settings.OPENAI_API_KEY',
        'api_key: str = Field(..., description="Your API key")',
        'headers = {"Authorization": f"Bearer {token}"}',
        "env:\n  DB_PASSWORD: ${{ secrets.DB_PASSWORD }}\n  API_KEY: ${{ vars.API_KEY }}",
        "apiVersion: v1\nkind: Secret\ndata:\n  password: <base64-encoded-password>",
        "Never commit your API key; rotate the access token monthly and keep secrets in a vault.",
        f"-----BEGIN CERTIFICATE-----\n{certificate}\n-----END CERTIFICATE-----",
        f"ssh-rsa {ssh_public.decode()} mira@laptop",
        f"image: registry.example.com/app@sha256:{sha256}",
        f"order {order_id} shipped to warehouse 12",
        "0x52908400098527886E0F7030069857D2E4169EE7 is an Ethereum address",
        "go.opentelemetry.io/otel v1.24.0 h1:0LAOdjNmQeSTzGBzduGe/rU4tZhMwL5rWgtp9Ku5Jfo=",
        # Placeholder credentials in tests and docs (re-review of #15)
        'client = Client(api_key="test-api-key", base_url="http://localhost")',
        'stripe.api_key = "fake-live-key"\n"OPENAI_API_KEY": "example-test-key"',
        "user = User(password=\"password123\")\nlogin(password='testpassword')",
        '{"hashed_password": "fakehashedsecret2", "api_key": "replacement-api-key"}',
        'headers["authorization"] = "Bearer fake-client-override"',
        ":param client_secret: Optional.\n:param api_key: Required.",
        'settings = {"password": "dummy_password1", "secret": "changeme123"}',
    ]


def cost_text() -> str:
    """100,000 characters that exercise the normalised view, as code, JSON and URLs do.

    Ordinary ASCII and non-ASCII letters, plus the characters the view acts on: backslash
    escapes, percent and HTML references, and characters NFKC changes (no-break space,
    ellipsis, fullwidth letters, a ligature, a superscript).
    """
    rng = random.Random(5)
    plain = list(string.ascii_letters + string.digits + " \n.,=:_-/+\"'(){}@#")
    wide = [chr(c) for c in (0xE9, 0xDF, 0xF8, 0xF1, 0x4E2D, 0x6587, 0x5B57, 0x65E5, 0x3A9)]
    wide += [chr(c) for c in (0x3C0, 0x20AC, 0x2014, 0x201C, 0x201D)]
    folding = [chr(c) for c in (0xA0, 0x2026, 0xFF21, 0xFF4B, 0xFB01, 0xB2, 0x2122)]
    backslash = chr(0x5C)
    escapes = [
        backslash + "n",
        backslash + "u00e9",
        backslash + "x41",
        backslash + backslash,
        "%20",
        "%2F",
        "&amp;",
        "&#x5f;",
        "&#39;",
        "&&",
        "100%",
    ]
    atoms = plain * 6 + wide * 2 + folding + escapes
    pieces: list[str] = []
    size = 0
    while size < 100_000:
        piece = rng.choice(atoms)
        pieces.append(piece)
        size += len(piece)
    return "".join(pieces)[:100_000]
