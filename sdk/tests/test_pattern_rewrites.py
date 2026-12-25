"""Every pattern WS1.4b rewrote for speed matches exactly what it matched before.

The rewrites only move a lookbehind from before a pattern's first literal (or letter) to
just after it, factor a prefix shared by every alternative out of an alternation, and spell
the SSN area-number rule as lookbehinds; regex engines skip ahead to a literal or a small
character class, but try a leading lookbehind at every position. ``BEFORE`` holds the
sources and flags as they were at f06e60d (WS1.3 head). Each pair is compared match for
match, span and groups, on every pairing of boundary characters around valid tokens and
near misses, and on generated text.
"""

from __future__ import annotations

import random
import re
import string

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from guardtrellis.detectors import pii, secrets
from guardtrellis.detectors.lazy import LazyPattern

_B = r"(?<![A-Za-z0-9_\-])"
_E = r"(?![A-Za-z0-9_\-])"
A = re.ASCII

# (where, name): (source before WS1.4b, flags)
BEFORE: dict[tuple[str, str], tuple[str, int]] = {
    ("CORE", "github_classic"): (r"(?<!\w)gh[pousr]_[A-Za-z0-9]{36}(?!\w)", 0),
    ("CORE", "github_fine_grained"): (r"(?<!\w)github_pat_[A-Za-z0-9_]{82}(?!\w)", 0),
    ("CORE", "aws_access_key_id"): (r"(?<!\w)(?:AKIA|ASIA)[A-Z0-9]{16}(?!\w)", 0),
    ("PREFIXED", "openai_api_key"): (
        _B + r"(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,250}"
        r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})" + _E,
        A,
    ),
    ("PREFIXED", "anthropic_api_key"): (
        _B + r"sk-ant-(?:api|admin|sid)[0-9]{2}-[A-Za-z0-9_\-]{32,250}" + _E,
        A,
    ),
    ("PREFIXED", "huggingface_token"): (_B + r"hf_[A-Za-z0-9]{34,40}" + _E, A),
    ("PREFIXED", "slack_token"): (
        _B + r"(?:xox[abeoprs]-[0-9]{6,15}-[A-Za-z0-9\-]{10,250}"
        r"|xapp-[0-9]-[A-Z0-9]{6,20}-[0-9]{6,20}-[a-z0-9]{20,100})"
        r"(?![A-Za-z0-9\-])",
        A,
    ),
    ("PREFIXED", "gitlab_token"): (
        _B + r"(?:glpat-[0-9A-Za-z_\-]{20,64}|gldt-[0-9A-Za-z_\-]{20,64}|glptt-[0-9a-f]{40})" + _E,
        A,
    ),
    ("PREFIXED", "npm_token"): (_B + r"npm_[A-Za-z0-9]{36}" + _E, A),
    ("PREFIXED", "pypi_token"): (_B + r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,500}" + _E, A),
    ("PREFIXED", "sendgrid_api_key"): (_B + r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}" + _E, A),
    ("PREFIXED", "digitalocean_token"): (_B + r"do[opr]_v1_[a-f0-9]{64}" + _E, A),
    ("PREFIXED", "shopify_token"): (_B + r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}" + _E, A),
    ("CONTEXTUAL", "twilio_api_key"): (_B + r"SK[0-9a-fA-F]{32}" + _E, A),
    ("WEAK", "google_api_key"): (_B + r"AIza[0-9A-Za-z_\-]{35}" + _E, A),
    ("WEAK", "jwt"): (
        _B
        + r"eyJ[A-Za-z0-9_\-]{10,4000}\.eyJ[A-Za-z0-9_\-]{10,8000}\.[A-Za-z0-9_\-]{10,4000}"
        + _E,
        A,
    ),
    ("ASSIGNMENTS", "credential_assignment"): (
        r"(?<![A-Za-z0-9])(?i:password|passwd|pwd|secret|secret_?key|client_?secret|api_?key"
        r"|apikey|access_?token|auth_?token|private_?token)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[^\s\"'`,;]{8,256})",
        A,
    ),
    ("ASSIGNMENTS", "bearer_token"): (
        r"(?<![A-Za-z0-9_\-])(?i:bearer)\s+"
        r"(?P<value>[A-Za-z0-9._~+/\-]{20,4000}=*)(?![A-Za-z0-9._~+/\-=])",
        A,
    ),
    ("PII", "phone"): (r"(?<![\w+])\+[1-9][0-9]{7,14}(?!\w)", 0),
    ("PII", "ssn"): (
        r"(?<!\w)(?!000|666|9[0-9]{2})[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?!\w)",
        0,
    ),
}


def test_lazy_patterns_respect_the_start_and_end_of_each_window():
    pattern = LazyPattern("word", re.IGNORECASE)
    text = "Word, word"
    first = pattern.match(text)
    assert first is not None and first.span() == (0, 4)
    for method in (pattern.search, pattern.match):
        assert method(text, 6, 9) is None
        last = method(text, 6, 10)
        assert last is not None and last.span() == (6, 10)
    assert list(pattern.finditer(text, 6, 9)) == []
    assert [item.span() for item in pattern.finditer(text, 6, 10)] == [(6, 10)]


def test_prefixed_tokens_do_not_start_inside_an_uppercase_identifier():
    # Exercise the builder directly as well as the module-level compiled expressions.
    start = re.compile(secrets._token("item_"))
    assert start.search("Xitem_") is None
    assert start.search("X.item_") is not None


def _current(where: str, name: str) -> re.Pattern[str]:
    if where == "PII":
        return pii.PATTERNS[name]
    if where == "CONTEXTUAL":
        return secrets.CONTEXTUAL[name][0]
    pattern: re.Pattern[str] = getattr(secrets, where)[name]
    return pattern


PAIRS = {
    key: (re.compile(source, flags), _current(*key)) for key, (source, flags) in BEFORE.items()
}
IDS = [f"{where}.{name}" for where, name in PAIRS]


def _matches(pattern: re.Pattern[str], text: str) -> list[tuple[object, ...]]:
    return [(m.span(), m.groups(), m.groupdict()) for m in pattern.finditer(text)]


def _r(rng: random.Random, n: int, alphabet: str) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


AN = string.ascii_letters + string.digits
URL = AN + "-_"
HEX = "0123456789abcdef"


def _tokens(rng: random.Random) -> list[str]:
    """Valid tokens of every rewritten format, at and around their length limits."""
    jwt_head = "eyJhbGciOiJIUzI1NiJ9"
    return [
        "ghp_" + _r(rng, 36, AN),
        "gho_" + _r(rng, 35, AN),
        "github_pat_" + _r(rng, 82, AN + "_"),
        "AKIA" + _r(rng, 16, string.ascii_uppercase + string.digits),
        "ASIA" + _r(rng, 17, string.ascii_uppercase),
        "sk-proj-" + _r(rng, 40, URL),
        "sk-admin-" + _r(rng, 251, URL),
        "sk-" + _r(rng, 20, AN) + "T3BlbkFJ" + _r(rng, 20, AN),
        "sk-ant-api03-" + _r(rng, 32, URL),
        "sk-ant-sid99-" + _r(rng, 31, URL),
        "hf_" + _r(rng, 34, AN),
        "hf_" + _r(rng, 41, AN),
        "xoxb-" + _r(rng, 11, string.digits) + "-" + _r(rng, 24, AN + "-"),
        "xapp-1-" + _r(rng, 11, string.ascii_uppercase) + "-1234567-" + _r(rng, 64, HEX),
        "glpat-" + _r(rng, 20, URL),
        "gldt-" + _r(rng, 64, URL),
        "glptt-" + _r(rng, 40, HEX),
        "npm_" + _r(rng, 36, AN),
        "pypi-AgEIcHlwaS5vcmc" + _r(rng, 50, URL),
        "SG." + _r(rng, 22, URL) + "." + _r(rng, 43, URL),
        "dop_v1_" + _r(rng, 64, HEX),
        "shpat_" + _r(rng, 32, HEX),
        "SK" + _r(rng, 32, HEX + "ABCDEF"),
        "AIza" + _r(rng, 35, URL),
        jwt_head + ".eyJ" + _r(rng, 20, URL) + "." + _r(rng, 43, URL),
        "password=" + _r(rng, 12, AN),
        "PASSWD: '" + _r(rng, 8, AN) + "'",
        "Pwd =" + _r(rng, 9, AN),
        "secret_key=" + _r(rng, 20, AN),
        "Secret=" + _r(rng, 20, AN),
        "client_secret: " + _r(rng, 30, AN + "+/"),
        "API_KEY=" + _r(rng, 32, HEX),
        "apikey=" + _r(rng, 16, AN),
        "access_token=" + _r(rng, 40, AN),
        "auth_token: " + _r(rng, 40, AN),
        "private_token=" + _r(rng, 20, AN),
        # Every optional "_" left out.
        "SecretKey=" + _r(rng, 20, AN),
        "clientsecret = " + _r(rng, 20, AN),
        "api" + "key: " + _r(rng, 20, AN),
        "AccessToken=" + _r(rng, 20, AN),
        "authtoken=" + _r(rng, 20, AN),
        "privatetoken=" + _r(rng, 20, AN),
        "Bearer " + _r(rng, 40, URL + "./+~") + "==",
        "BEARER\t" + _r(rng, 20, AN),
        "+" + _r(rng, 11, string.digits),
        "+0" + _r(rng, 9, string.digits),
        "123-45-6789",
        "000-12-3456",
        "666-12-3456",
        "900-12-3456",
        "899-00-1234",
        "899-12-0000",
        "665-12-3456",
    ]


# Characters that can sit right before or after a token: word characters in and out of
# ASCII, each token alphabet's punctuation, the letters the rewrites move, and the start
# characters of other formats.
EDGES = (
    ["", " ", "\n", "\t", "_", "-", ".", "+", "/", "=", ":", '"', "'", "@", "#", "~"]
    + list("aAgGsSpPcCbBkKxX09")
    + [chr(code) for code in (0xE9, 0xDF, 0x4E2D, 0xB2, 0x663, 0xFF21, 0x301, 0x200B, 0x212A)]
)


@pytest.mark.parametrize("pair", PAIRS.values(), ids=IDS)
def test_flags_are_unchanged(pair):
    before, after = pair
    assert after.flags == before.flags


@pytest.mark.parametrize("pair", PAIRS.values(), ids=IDS)
def test_every_boundary_pairing_matches_as_before(pair):
    before, after = pair
    tokens = _tokens(random.Random(20261202))
    checked = 0
    for token in tokens:
        for left in EDGES:
            for right in EDGES:
                text = left + token + right
                assert _matches(after, text) == _matches(before, text), (left, token[:12], right)
                checked += 1
    # Tokens run together, and every prefix and suffix of each (shorter than the limits).
    for first in tokens:
        for second in tokens:
            for joint in ("", " ", "-", "x"):
                text = first + joint + second
                assert _matches(after, text) == _matches(before, text)
        for cut in range(1, len(first)):
            for text in (first[:cut], first[cut:], first[:cut] + "!" + first[cut:]):
                assert _matches(after, text) == _matches(before, text)
    assert checked == len(tokens) * len(EDGES) ** 2


ATOMS = [
    "gh",
    "ghp_",
    "github_pat_",
    "A",
    "AKIA",
    "ASIA",
    "KIA",
    "sk-",
    "sk-ant-api01-",
    "proj-",
    "hf_",
    "x",
    "xox",
    "xoxb-",
    "xapp-1-",
    "gl",
    "glpat-",
    "gldt-",
    "glptt-",
    "npm_",
    "pypi-AgEIcHlwaS5vcmc",
    "SG.",
    "do",
    "dop_v1_",
    "shp",
    "shpat_",
    "SK",
    "AIza",
    "eyJ",
    ".eyJ",
    "T3BlbkFJ",
    "password",
    "PASSWD",
    "Pwd",
    "secret",
    "_key",
    "client_",
    "Api",
    "key",
    "access_token",
    "auth_token",
    "private_token",
    "bearer",
    "Bearer ",
    "+",
    "000",
    "666",
    "9",
    "-",
    "_",
    ".",
    "=",
    ":",
    " ",
    "\t",
    "\n",
    '"',
    "'",
    chr(0xE9),
    chr(0x212A),
    chr(0x663),
    "0123456789",
    "abcdef0123456789",
    "ABCDEFGHIJKLMNOP",
    "Zz9",
    "a" * 8,
    "0" * 7,
    "Ab3" * 12,
    "f" * 32,
    "x" * 20,
]


@settings(
    max_examples=1000,
    derandomize=True,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(st.lists(st.sampled_from(ATOMS), max_size=40).map("".join))
def test_generated_text_matches_as_before(text):
    for before, after in PAIRS.values():
        assert _matches(after, text) == _matches(before, text)


def test_placeholder_word_preserves_matches_at_ascii_and_unicode_boundaries():
    before = re.compile(
        r"(?<![A-Za-z])(?i:your|my|our|example|sample|test(?:ing)?|fake|dummy|mock|demo"
        r"|change[-_.]?me|here|todo|tbd|fixme|x{3,}|placeholder|replace(?:ment)?|insert"
        r"|redacted|synthetic|fixture|invalid|local|dev|default|foo|bar|baz|stub|none|null"
        r"|required|optional|string|value|field|env"
        r"|secret|password|passwd|pwd|key|token|api|apikey|auth|credential|cred|bearer)s?"
        r"(?![A-Za-z])",
        re.ASCII,
    )
    after = secrets.PLACEHOLDER_WORD
    assert after.flags == before.flags
    for word in ("example", "APIkeys", "TESTING", "change_me", "change.me", "raw", "xx", "XXX"):
        for left in EDGES:
            for right in EDGES:
                text = left + word + right
                assert _matches(after, text) == _matches(before, text), (left, word, right)


# --- The normalised view's scan ------------------------------------------------------------

_BACKSLASH = chr(0x5C)
VIEW_ATOMS = [
    _BACKSLASH,
    _BACKSLASH * 2,
    _BACKSLASH + "u",
    _BACKSLASH + "U",
    _BACKSLASH + "x",
    _BACKSLASH + "u{",
    "}",
    "%",
    "&",
    "&#",
    "&#x",
    ";",
    "0",
    "4",
    "7",
    "8",
    "a",
    "F",
    "G",
    "0041",
    "00e9",
    "0010FFFF",
    "110000",
    chr(0x1B) + "[",
    "31m",
    chr(0x1B),
    chr(0x07),
    chr(0x7F),
    chr(0x00),
    chr(0xA0),
    chr(0xE9),
    chr(0xFF21),
    chr(0x2026),
    chr(0x200B),
    chr(0x0301),
    chr(0xE0041),
    " ",
    "\n",
]


@settings(max_examples=1000, derandomize=True, deadline=None)
@given(st.lists(st.sampled_from(VIEW_ATOMS), max_size=60).map("".join))
def test_the_view_tries_its_alternation_only_where_a_match_can_start(text):
    from guardtrellis import _secret_formats as formats

    changing = frozenset(c for c in set(text) if c > chr(0x7F) and formats._fold(c) != c)
    # Every non-ASCII character listed, and the class of all of them (over the limit).
    everything = frozenset(map(chr, range(0x80, 0x80 + formats.MAX_LISTED_WIDE + 1)))
    for listed in (changing, frozenset(), changing | everything):
        expected = [
            (m.span(), m.lastgroup, m.groups()) for m in formats._special_for(listed).finditer(text)
        ]
        found = [(m.span(), m.lastgroup, m.groups()) for m in formats._specials(text, listed)]
        assert found == expected
