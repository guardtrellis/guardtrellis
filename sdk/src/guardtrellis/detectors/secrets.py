"""Secret pattern data: what each secret detector matches and the filters it applies.

The matching code is in guardtrellis._secret_formats and guardtrellis.scanners; the
decision-table class of every finding code is in guardtrellis.detectors.catalogue.
Every pattern is bounded and anchored on a distinctive prefix, keyword or envelope.
"""

from __future__ import annotations

import re


def _after(boundary: str, prefix: str) -> str:
    """``prefix`` (a literal), then a check behind it that ``boundary`` does not come just
    before it: the same matches as ``(?<!boundary)prefix``, but a pattern that starts with
    a literal lets the regex engine jump to where it occurs instead of trying the lookbehind
    at every position (about 25 times faster on text without the prefix, Python 3.12)."""
    literal = re.escape(prefix)
    return f"{literal}(?<!{boundary}{literal})"


# Formats covered since 0.1. The legacy-0.2 profile runs only these and the envelope.
# Each matches what 0.2.1's "(?<!\w)gh[pousr]_..." did; only the order of the checks moved.
CORE = {
    "github_classic": re.compile(_after(r"\w", "gh") + r"[pousr]_[A-Za-z0-9]{36}(?!\w)"),
    "github_fine_grained": re.compile(_after(r"\w", "github_pat_") + r"[A-Za-z0-9_]{82}(?!\w)"),
    "aws_access_key_id": re.compile(_after(r"\w", "A") + r"(?:KIA|SIA)[A-Z0-9]{16}(?!\w)"),
}

# Private-key envelopes. The scanner reads the label to find the matching footer; the
# encoded pass accepts any label.
PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
)
ANY_PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----")
# A private-key envelope without its footer covers the base64 body that follows the
# header, never the rest of the input. The footer is searched for this far.
MAX_PEM_CHARS = 16_384
PEM_BODY = re.compile(
    r"(?:(?:[ \t]|\r?\n|\\[rn])+"
    r"(?:Proc-Type:[^\r\n\\]{0,80}|DEK-Info:[^\r\n\\]{0,120}|[A-Za-z0-9+/=]{16,}"
    r"|[A-Za-z0-9+/=]{1,15}(?=[ \t]*(?:\r?\n|\\[rn]|[\"'`]|$))))*"
)

_B = r"(?<![A-Za-z0-9_\-])"  # token start: not inside a longer identifier
_E = r"(?![A-Za-z0-9_\-])"  # token end


def _token(prefix: str) -> str:
    """A token starting with the literal ``prefix``: ``_B + prefix``, checked in the faster
    order (``_after``)."""
    return _after(r"[A-Za-z0-9_\-]", prefix)


# High-confidence, vendor-prefixed shapes: safe to BLOCK by default.
PREFIXED = {
    # A prefix shared by every alternative is written once, before them: the same matches.
    "openai_api_key": re.compile(
        _token("sk-") + r"(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,250}"
        r"|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})" + _E,
        re.ASCII,
    ),
    "anthropic_api_key": re.compile(
        _token("sk-ant-") + r"(?:api|admin|sid)[0-9]{2}-[A-Za-z0-9_\-]{32,250}" + _E, re.ASCII
    ),
    "huggingface_token": re.compile(_token("hf_") + r"[A-Za-z0-9]{34,40}" + _E, re.ASCII),
    "slack_token": re.compile(
        _token("x") + r"(?:ox[abeoprs]-[0-9]{6,15}-[A-Za-z0-9\-]{10,250}"
        r"|app-[0-9]-[A-Z0-9]{6,20}-[0-9]{6,20}-[a-z0-9]{20,100})"
        # Slack tokens never contain "_", so one that follows ends the token.
        r"(?![A-Za-z0-9\-])",
        re.ASCII,
    ),
    "slack_webhook": re.compile(
        r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_\-]{20,250}",
        re.ASCII,
    ),
    "gitlab_token": re.compile(
        _token("gl")
        + r"(?:pat-[0-9A-Za-z_\-]{20,64}|dt-[0-9A-Za-z_\-]{20,64}|ptt-[0-9a-f]{40})"
        + _E,
        re.ASCII,
    ),
    "npm_token": re.compile(_token("npm_") + r"[A-Za-z0-9]{36}" + _E, re.ASCII),
    "pypi_token": re.compile(
        _token("pypi-AgEIcHlwaS5vcmc") + r"[A-Za-z0-9_\-]{50,500}" + _E, re.ASCII
    ),
    "sendgrid_api_key": re.compile(
        _token("SG.") + r"[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}" + _E, re.ASCII
    ),
    "telegram_bot_token": re.compile(r"(?<![0-9])[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}" + _E, re.ASCII),
    "digitalocean_token": re.compile(_token("do") + r"[opr]_v1_[a-f0-9]{64}" + _E, re.ASCII),
    "shopify_token": re.compile(_token("shp") + r"(?:at|ss|ca|pa)_[a-fA-F0-9]{32}" + _E, re.ASCII),
    "azure_storage_key": re.compile(
        r"(?i:AccountKey)=(?-i:[A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])", re.ASCII
    ),
}

# Shapes too generic to stand alone: reported only with a vendor keyword nearby.
CONTEXTUAL = {
    "twilio_api_key": (
        re.compile(_token("SK") + r"[0-9a-fA-F]{32}" + _E, re.ASCII),
        re.compile(r"(?i:twilio)", re.ASCII),
    ),
}
CONTEXT_BEFORE = 80  # characters searched for the keyword before a match
CONTEXT_AFTER = 24  # and after it

# Real formats with weaker evidence (keys that are public by design, bearer formats that
# test fixtures use freely). Scanners report them with their weak action, WARN by default.
WEAK = {
    "google_api_key": re.compile(_token("AIza") + r"[0-9A-Za-z_\-]{35}" + _E, re.ASCII),
    "jwt": re.compile(
        _token("eyJ")
        + r"[A-Za-z0-9_\-]{10,4000}\.eyJ[A-Za-z0-9_\-]{10,8000}\.[A-Za-z0-9_\-]{10,4000}"
        + _E,
        re.ASCII,
    ),
}

# Keyword-anchored values: higher false-positive risk, so opt-in and weak.
# A whole value that is a placeholder, template or reference rather than a secret. Matched
# against the entire value, so a real secret with one of these words attached still counts.
PLACEHOLDER_VALUE = re.compile(
    r"\$\{\{.*\}\}|\$\{[^}]*\}|\$\([^)]*\)|\$[A-Z_][A-Z0-9_]*|<[^<>]*>|\{\{.*\}\}"
    r"|\{[a-z_][\w.]*\}|%\([a-z_]\w*\)s|#\{[^}]*\}|\*+|x+|X+|\.{3,}|-{3,}|_{3,}"
    r"|(?i:change_?me|password|passwd|secret|example|sample|dummy|fake|mock|test|demo"
    r"|redacted|hidden|masked|null|nil|none|undefined|true|false|todo|tbd|fixme"
    r"|placeholder|insert|replace|required|optional|string|str|env)"
    r"|(?:your|my|the)[_\-][a-z_\-]+"
    # The parameters of a password hash, without salt or hash ($argon2id$v=19$m=65536).
    r"|\$[a-z][a-z0-9-]{1,31}(?:\$[a-z]=[0-9]{1,10})+",
    re.ASCII,
)
# Code rather than a literal value: calls, indexing, interpolation, paths and URLs.
CODE_VALUE = re.compile(r"[()\[\]{}<>]|\$\{|\$\(|^(?:[~.]?/|[A-Za-z]:\\|[A-Za-z][\w+.\-]*://)")
# Code references rather than literal values: constant and environment variable names
# (DB_PASSWORD, POSTGRES_PASSWORD_2), camelCase names (apiKeyValue) and dotted paths
# (settings.db.password).
IDENTIFIER_VALUE = re.compile(
    r"[A-Z]+[0-9]*(?:_[A-Z]+[0-9]*)+(?:_[0-9]{1,3})?|[a-z]+(?:[A-Z][a-z]+)+"
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+",
    re.ASCII,
)
# Words joined by "-", "_" or "." (test-api-key, correct-horse-battery-staple). A phrase
# with a placeholder or credential word in it is a placeholder; any other may be a
# passphrase, and is reported.
WORD_PHRASE = re.compile(r"[A-Za-z]+(?:[-_.][A-Za-z]+)+", re.ASCII)
# Two or three plain words (lower case or capitalised) are a test value or prose
# (should-not-propagate); a passphrase has four or more, or a word in mixed case.
PLAIN_WORD = re.compile(r"[a-z]+|[A-Z][a-z]+", re.ASCII)
MIN_PASSPHRASE_WORDS = 4
# Unquoted, a snake_case name is a variable in code (api_key=async_provider); quoted, it
# may be a passphrase.
UNQUOTED_NAME = re.compile(r"[a-z]+(?:_[a-z]+)+", re.ASCII)
# Unquoted, a phrase with more words after it on the line is prose ("api_key:
# Explicitly-provided API key, or None").
PROSE_AFTER = re.compile(r"[ \t]+[A-Za-z]", re.ASCII)
PLACEHOLDER_WORD = re.compile(
    r"(?<![A-Za-z])(?i:your|my|our|example|sample|test(?:ing)?|fake|dummy|mock|demo"
    r"|change[-_.]?me|here|todo|tbd|fixme|x{3,}|placeholder|replace(?:ment)?|insert"
    r"|redacted|synthetic|fixture|invalid|local|dev|default|foo|bar|baz|stub|none|null"
    r"|required|optional|string|value|field|env"
    r"|secret|password|passwd|pwd|key|token|api|apikey|auth|credential|cred|bearer)s?"
    r"(?![A-Za-z])",
    re.ASCII,
)
# A placeholder word at either end of a value (fakehashedsecret2, password123,
# EXAMPLE<value>). The value counts only if what is left still reads as a secret, so a
# real value with one of these words attached is still reported.
PLACEHOLDER_AFFIX = (
    r"(?i:example|sample|dummy|fake|mock|test|demo|change_?me|password|passwd|secret"
    r"|placeholder|replace(?:ment)?|insert|redacted|todo|your|my|the|x{3,})"
)
PLACEHOLDER_PREFIX = re.compile(PLACEHOLDER_AFFIX + r"[-_.]?", re.ASCII)
PLACEHOLDER_SUFFIX = re.compile(r"[-_.]?" + PLACEHOLDER_AFFIX + r"\d{0,3}\Z", re.ASCII)
# String escapes and a trailing "." or ":" of prose are set aside when judging whether a
# value is a placeholder (":param client_secret: Optional.", "KEY=your-key-here\\n" in a
# notebook cell). Length and entropy are judged on the value as written.
VALUE_TAIL = re.compile(r"(?:[.:]|\\[nrt])+\Z", re.ASCII)
MIN_ASSIGNMENT_ENTROPY = 3.0  # Shannon entropy, bits per character
ASSIGNMENTS = {
    "aws_secret_access_key": re.compile(
        r"(?i:aws_?secret_?access_?key|aws_?secret)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
        re.ASCII,
    ),
    # The keyword (password|passwd|pwd|secret|secret_?key|client_?secret|api_?key|apikey
    # |access_?token|auth_?token|private_?token, any case) not after a letter or digit,
    # written as its first letter, then the boundary, then the rest of each keyword in the
    # same order, chosen by that letter: the same matches, but the regex engine skips to
    # those four letters instead of trying the alternation at every position.
    "credential_assignment": re.compile(
        r"[PpSsCcAa](?<![A-Za-z0-9][PpSsCcAa])"
        r"(?:(?<=[Pp])(?i:assword|asswd|wd|rivate_?token)|(?<=[Ss])(?i:ecret|ecret_?key)"
        r"|(?<=[Cc])(?i:lient_?secret)|(?<=[Aa])(?i:pi_?key|pikey|ccess_?token|uth_?token))"
        r"[\"']?\s*[:=]\s*[\"']?(?P<value>[^\s\"'`,;]{8,256})",
        re.ASCII,
    ),
    # "(?<![A-Za-z0-9_\-])(?i:bearer)", written first letter first in the same way.
    "bearer_token": re.compile(
        r"[Bb](?<![A-Za-z0-9_\-][Bb])(?i:earer)\s+"
        r"(?P<value>[A-Za-z0-9._~+/\-]{20,4000}=*)(?![A-Za-z0-9._~+/\-=])",
        re.ASCII,
    ),
    "datadog_api_key": re.compile(
        r"(?i:dd_?api_?key|datadog_?api_?key)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[a-f0-9]{32})(?![a-f0-9])",
        re.ASCII,
    ),
}

# Where a self-delimiting token above, or a connection string, can start: its literal
# prefix and the first characters of its shape, so ordinary words ("SKU-1234") never
# qualify. The engine rescans its normalised view from these where invisible characters
# were removed in or around a token, since a key with one inside and another after it
# otherwise runs into the next word there and loses its end boundary (int fix 3 reviews
# 2 and 3). Group "context": a keyword-anchored format, scanned with the text before it.
# Group "uri": a connection string, which may hold "@", "?" and "&" until whitespace or a
# quote. A test keeps every format of the readiness corpus covered.
TOKEN_START = re.compile(
    r"gh[pousr]_(?=[A-Za-z0-9]{8})"
    r"|github_pat_(?=[A-Za-z0-9_]{8})"
    r"|A[KS]IA(?=[A-Z0-9]{16})"
    r"|sk-(?=(?:proj|svcacct|admin|ant)-|[A-Za-z0-9]{20})"
    r"|[sr]k_(?:live|test)_(?=[A-Za-z0-9]{8})"
    r"|hf_(?=[A-Za-z0-9]{8})"
    r"|xox[abeoprs]-(?=[0-9])|xapp-(?=[0-9])"
    r"|https://hooks\.slack\.com/"
    r"|gl(?:pat|dt|ptt)-(?=[0-9A-Za-z_\-]{8})"
    r"|npm_(?=[A-Za-z0-9]{8})"
    r"|pypi-AgEIcHlwaS5vcmc"
    r"|SG\.(?=[A-Za-z0-9_\-]{8})"
    r"|do[opr]_v1_(?=[a-f0-9]{8})"
    r"|shp(?:at|ss|ca|pa)_(?=[a-fA-F0-9]{8})"
    r"|AIza(?=[0-9A-Za-z_\-]{8})"
    r"|eyJ(?=[A-Za-z0-9_\-]{8})"
    r"|(?i:accountkey=)(?=[A-Za-z0-9+/]{8})"
    r"|(?<![0-9])[0-9]{8,10}:AA(?=[0-9A-Za-z_\-]{8})"
    r"|(?P<context>SK(?=[0-9a-fA-F]{32}))"
    r"|(?P<uri>(?i:postgresql|postgres|mongodb(?:\+srv)?|mysql|mariadb|rediss?|amqps?)://)",
    re.ASCII,
)

# Fragments that every match of a pattern contains. A pattern runs only when one occurs,
# which keeps cost flat on text with no candidates. Case-sensitive patterns are checked
# against the text as written; the names in CASE_INSENSITIVE against the lower-cased text.
HINTS: dict[str, tuple[str, ...]] = {
    "openai_api_key": ("sk-",),
    "anthropic_api_key": ("sk-ant-",),
    "huggingface_token": ("hf_",),
    "slack_token": ("xox", "xapp-"),
    "slack_webhook": ("hooks.slack.com/",),
    "gitlab_token": ("glpat-", "gldt-", "glptt-"),
    "npm_token": ("npm_",),
    "pypi_token": ("pypi-AgEIcHlwaS5vcmc",),
    "sendgrid_api_key": ("SG.",),
    "telegram_bot_token": (":AA",),
    "digitalocean_token": ("_v1_",),
    "shopify_token": ("shpat_", "shpss_", "shpca_", "shppa_"),
    "azure_storage_key": ("accountkey=",),
    "twilio_api_key": ("SK",),
    "google_api_key": ("AIza",),
    "jwt": ("eyJ",),
    "aws_secret_access_key": ("aws",),
    "credential_assignment": ("pass", "pwd", "secret", "api", "token"),
    "bearer_token": ("bearer",),
    "datadog_api_key": ("api",),
}
CASE_INSENSITIVE = frozenset(
    {
        "azure_storage_key",
        "aws_secret_access_key",
        "credential_assignment",
        "bearer_token",
        "datadog_api_key",
    }
)
