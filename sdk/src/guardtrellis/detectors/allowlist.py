"""Documented examples: values published in vendor or standards documentation, never live.

The default profile does not report them; legacy-0.2 still does. Credential examples are
kept as SHA-256 digests so the repository never carries a credential-shaped literal.
This is not a suppression mechanism for a caller's own values (that is WS1.6's job).
"""

from __future__ import annotations

import hashlib
import re
from typing import Final

# Every rule here matches a whole value, never part of one: decoration added to a real
# credential (an EXAMPLE suffix, a run of x) must not hide it.

# AWS documentation's example access key IDs (AKIAIOSFODNN7EXAMPLE and its kin): a key ID
# is exactly 20 characters, so the word fills its last seven.
AWS_EXAMPLE_KEY_ID: Final = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{9}EXAMPLE")
# Documentation writes a token's secret part as x's (ghp_xxxx..., sk-proj-xxxx...). It is a
# placeholder only when everything after the vendor prefix is x's and separators.
VENDOR_PREFIX: Final = re.compile(
    r"github_pat_|gh[pousr]_|sk-ant-[a-z]+[0-9]{2}-|sk-(?:proj|svcacct|admin)-|sk-|hf_"
    r"|gl(?:pat|dt|ptt)-|npm_|pypi-AgEIcHlwaS5vcmc|SG\.|do[opr]_v1_|shp(?:at|ss|ca|pa)_"
    r"|AIza|[rs]k_(?:live|test)_|AKIA|ASIA|SK"
)
PLACEHOLDER_BODY: Final = re.compile(r"\A(?=(?:[._\-]*[xX]){8})[xX._\-]+")
# Slack's documented incoming-webhook placeholder: all-zero workspace and channel IDs,
# which no real workspace has, whatever the token part says.
SLACK_WEBHOOK_PLACEHOLDER: Final = re.compile(
    r"https://hooks\.slack\.com/(?:services|workflows|triggers)/T0+/B0+/[A-Za-z0-9]+"
)

# Private-key markers rather than keys: a header that closes a string literal or trails
# off ("...") with no key material after it (code constants, comments, docs), or an
# envelope whose body is a placeholder such as <key bytes>.
KEY_MATERIAL: Final = re.compile(r"[A-Za-z0-9+/]{40,}")
KEY_MATERIAL_WINDOW: Final = 256
# A header closing a literal, possibly after escaped line ends (b"-----BEGIN ...-----\n"),
# or trailing off.
MARKER_AFTER: Final = re.compile(r"(?<=-)(?:\\[rn])*(?:[\"'`]|\.\.\.|\u2026)")
BODY_PLACEHOLDER: Final = re.compile(r"<[^<>\n]{1,40}>|\.\.\.|\u2026|x{4,}|X{4,}|REDACTED")

# SHA-256 of example credentials that carry no marker.
SECRET_EXAMPLE_DIGESTS: Final = {
    "7f75367e7881255134e1375e723d1dea8ad5f6a4fdb79d938df1f1754a830606": (
        "jwt.io's default example token (HS256, sub 1234567890, John Doe)"
    ),
    "2cafc0970149a84f3b9e62eaf169f36f59907a3b3e31f7b82e68c69cd27f7326": (
        "Stripe API reference test secret key"
    ),
    "78314b11be2e581549ac1c4f616563fad3fdf0c3b71678f6e2299182080e0598": (
        "AWS documentation's example secret access key (IAM)"
    ),
    "e21b597ba6b9cafa59d9ebc4d65c0385f5eb3fa56abab2607fa76589ad849a33": (
        "AWS documentation's example secret access key (STS)"
    ),
    "6c4bdd45bcf532df3a6b4dcd59d916d548a28b9a138b5a7e119828ab90eface7": (
        "AWS documentation's example session token (STS, AQoEXAMPLE...)"
    ),
    "e8a0614b6747a06ff9a2728dd2250bf13068310cd2550ebc3cecd4d287a4e259": (
        "AWS Signature Version 4 test suite's example secret access key"
    ),
}

# Test card numbers published by card networks and processors (Stripe, Adyen, Braintree,
# PayPal): they pass Luhn and an issuer range but are never issued to a person.
TEST_CARD_NUMBERS: Final = frozenset(
    {
        "4111111111111111",
        "4242424242424242",
        "4012888888881881",
        "4000056655665556",
        "4222222222222",
        "5555555555554444",
        "5105105105105100",
        "5200828282828210",
        "2223003122003222",
        "378282246310005",
        "371449635398431",
        "378734493671000",
        "6011111111111117",
        "6011000990139424",
        "30569309025904",
        "3530111333300000",
        "3566002020360505",
        "6200000000000005",
    }
)

# IBANs used as examples in ISO 13616, national bank documentation and Wikipedia.
EXAMPLE_IBANS: Final = frozenset(
    {
        "GB82WEST12345698765432",
        "GB29NWBK60161331926819",
        "DE89370400440532013000",
        "FR1420041010050500013M02606",
        "NL91ABNA0417164300",
        "ES9121000418450200051332",
        "IT60X0542811101000000123456",
        "CH9300762011623852957",
    }
)


def documented_secret(value: str) -> bool:
    """True only for a whole published example or a token that is all placeholder."""
    if AWS_EXAMPLE_KEY_ID.fullmatch(value) or SLACK_WEBHOOK_PLACEHOLDER.fullmatch(value):
        return True
    prefix = VENDOR_PREFIX.match(value)
    if prefix is not None and PLACEHOLDER_BODY.fullmatch(value[prefix.end() :]):
        return True
    # surrogatepass: a lone surrogate (from a decoded escape) is data, not an error.
    digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
    return digest in SECRET_EXAMPLE_DIGESTS


def key_marker(text: str, header_end: int, body_end: int) -> bool:
    """True when a private-key header at text[..header_end] is a marker, not a key.

    body_end is where the envelope ends (after the footer, or after the body).
    """
    material = KEY_MATERIAL.search(text, header_end, header_end + KEY_MATERIAL_WINDOW)
    if material is not None:
        return False
    if MARKER_AFTER.match(text, header_end):
        return True
    return BODY_PLACEHOLDER.search(text, header_end, body_end) is not None


def documented_pii(name: str, value: str) -> bool:
    if name == "card":
        return "".join(c for c in value if c.isdigit()) in TEST_CARD_NUMBERS
    if name == "iban":
        return value.replace(" ", "") in EXAMPLE_IBANS
    return False
