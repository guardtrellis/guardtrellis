"""Readiness corpus, generated at run time.

No credential-shaped literal is stored in the repository: every value is built from a
fixed-seed generator in the documented shape of its format, so the files never trip
secret scanning or push protection, and every run sees the same values.

Each case names the smallest SecretScanner/PIIScanner profile expected to catch it.
"""

from __future__ import annotations

import base64
import json
import random
import string
from dataclasses import dataclass

AN = string.ascii_letters + string.digits
UP = string.ascii_uppercase + string.digits
HEX = "0123456789abcdef"
URL = AN + "-_"
BACKSLASH = chr(0x5C)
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


def evasion_cases() -> list[Case]:
    """Covered formats disguised the ways an agent transcript or file can carry them.

    Only shapes that 0.2.1 missed count as disguises; see regression_cases() for the
    shapes it already handled.
    """
    rng = _rng()
    token = "ghp_" + "".join(rng.choice(AN) for _ in range(36))
    openai = "sk-proj-" + "".join(rng.choice(AN) for _ in range(60))
    escaped = json.dumps({"t": token}).replace("_", BACKSLASH + "u005f")
    encoded = base64.b64encode(f"export GITHUB_TOKEN={token}".encode()).decode()
    zero_width = token[:20] + ZERO_WIDTH_SPACE + token[20:]
    fullwidth = "".join(chr(ord(c) + 0xFEE0) if c.isalnum() else c for c in token[:4]) + token[4:]
    soft_hyphen = openai[:12] + SOFT_HYPHEN + openai[12:]
    return [
        Case("json_escaped_github", escaped, escaped[7:-2], "default"),
        Case("base64_github", f"payload: {encoded}", encoded, "default"),
        Case("zero_width_github", f"token {zero_width} end", zero_width, "default"),
        Case("fullwidth_github", f"token {fullwidth} end", fullwidth, "default"),
        Case("soft_hyphen_openai", f"key {soft_hyphen} end", soft_hyphen, "default"),
    ]


def regression_cases() -> list[Case]:
    """Shapes 0.2.1 already caught (a leading byte-order mark, CRLF line ends).

    Not disguises: they stay here so neither profile ever regresses on them.
    """
    rng = _rng()
    token = "ghp_" + "".join(rng.choice(AN) for _ in range(36))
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


def pii_cases() -> list[Case]:
    aadhaar = "23456789012" + _verhoeff_check_digit("23456789012")
    aadhaar = f"{aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}"
    return [
        Case("email", "Contact mira@example.org about it", "mira@example.org", "email"),
        Case("e164_phone", "Call +12025550123 tomorrow", "+12025550123", "phone"),
        Case("ssn", "SSN 123-45-6789 on file", "123-45-6789", "ssn"),
        Case("visa_spaced", "Card 4111 1111 1111 1111 exp 12/29", "4111 1111 1111 1111", "card"),
        Case("mastercard_contiguous", "card=5555555555554444;", "5555555555554444", "card"),
        Case("amex_hyphen", "Amex 3782-822463-10005 on file", "3782-822463-10005", "card"),
        Case(
            "iban_gb_spaced",
            "IBAN GB82 WEST 1234 5698 7654 32",
            "GB82 WEST 1234 5698 7654 32",
            "iban",
        ),
        Case(
            "iban_de_compact",
            "pay to DE89370400440532013000 today",
            "DE89370400440532013000",
            "iban",
        ),
        Case("aadhaar", f"Aadhaar {aadhaar} verified", aadhaar, "aadhaar"),
        Case("pan_india", "PAN ABCPE1234F on file", "ABCPE1234F", "pan"),
        Case("india_mobile", "My number is 98765 43210", "98765 43210", "in_mobile"),
    ]


def benign_cases() -> list[str]:
    """Hard negatives that a default or fully opted-in scanner must ALLOW."""
    rng = _rng()
    sha256 = "".join(rng.choice(HEX) for _ in range(64))
    sha512_b64 = base64.b64encode(bytes(rng.randrange(256) for _ in range(64))).decode()
    png = base64.b64encode(
        bytes([137, 80, 78, 71]) + bytes(rng.randrange(256) for _ in range(3000))
    ).decode()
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
    ]
