"""PII pattern data: shapes, payment-card context and the checksum tables validators use.

The matching code is in guardtrellis.scanners and guardtrellis._pii_checksums; the
decision-table class of every finding code is in guardtrellis.detectors.catalogue.
"""

from __future__ import annotations

import re

from .lazy import LazyPattern

# Shapes by format name; codes are pii_<name>. Card, IBAN and Aadhaar matches must also
# pass their validator.
PATTERNS = {
    "email": re.compile(
        r"(?<![\w.!#$%&'*+/=?^`{|}~@-])"
        r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]"
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{0,63}"
        r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}"
        r"[A-Za-z]{2,63}(?![\w@-])"
    ),
    # Every format starts with its first character (class) and checks the boundary just
    # after it ("[0-9](?<![...][0-9])" rather than "(?<![...])[0-9]"): the same matches,
    # but the regex engine can skip ahead to candidate characters.
    "phone": re.compile(r"\+(?<![\w+]\+)[1-9][0-9]{7,14}(?!\w)"),
    # The area number is not 000, 666 or 9xx: "(?!000|666|9[0-9]{2})[0-9]{3}" before the
    # dash is "[0-8][0-9]{2}(?<!000)(?<!666)", since the three characters are digits.
    "ssn": re.compile(
        r"[0-8](?<!\w[0-8])[0-9]{2}(?<!000)(?<!666)-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?!\w)"
    ),
    "card": re.compile(
        r"[0-9](?<![\w+\-.][0-9])"
        r"(?:[0-9]{3}(?P<sep>[ \-]?)[0-9]{4}(?P=sep)[0-9]{4}(?P=sep)[0-9]{1,7}"
        r"|(?<=3)[47][0-9]{2}(?P<asep>[ \-]?)[0-9]{6}(?P=asep)[0-9]{5})(?![\w\-]|\.[0-9])",
        re.ASCII,
    ),
    "iban": re.compile(
        r"[A-Z](?<![A-Za-z0-9][A-Z])[A-Z][0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    "aadhaar": re.compile(
        r"[2-9](?<![\w+\-.][2-9])[0-9]{3}(?P<sep>[ \-]?)[0-9]{4}(?P=sep)[0-9]{4}"
        r"(?![\w\-]|\.[0-9])",
        re.ASCII,
    ),
    "pan": re.compile(
        r"[A-Z](?<![A-Za-z0-9][A-Z])[A-Z]{2}[PCHFATBLJG][A-Z][0-9]{4}[A-Z](?![A-Za-z0-9])",
        re.ASCII,
    ),
    "in_mobile": re.compile(
        r"[6-9](?:(?<![\w+\-.][6-9])|(?<=\+91-[6-9]))[0-9]{4}[ \-]?[0-9]{5}(?![\w\-]|\.[0-9])",
        re.ASCII,
    ),
}
# Formats the default profile reads only with their own word nearby (detection boost). On
# their own (``formats=[...]``) the shapes match any number of that length; on the pinned
# real-file corpus they matched 57 (resource IDs, byte counts, coordinates, timestamps),
# none next to such a word. A match needs one within CONTEXT_FORMAT_BEFORE characters
# before it or CONTEXT_FORMAT_AFTER after it. Compiled on first use (``lazy``).
CONTEXT_FORMATS = {
    "aadhaar": LazyPattern(r"(?<![A-Za-z])(?:(?i:aadhaa?r|uidai)|UID)(?![A-Za-z])", re.ASCII),
    "pan": LazyPattern(
        r"(?<![A-Za-z])(?:PAN|(?i:permanent\s+account\s+number))(?![A-Za-z])", re.ASCII
    ),
    # Words that name a phone, or "number", "contact" and "call" only where they do (review
    # 1, S1: "Order number 9876543210", "Call ID ..." and "contact_id=..." are not phones).
    # A two-word phrase is written with one space, so its hint can be the whole phrase.
    # "cell" before a spreadsheet reference (cell A1) is not a phone (review 2).
    "in_mobile": LazyPattern(
        r"(?<![A-Za-z])(?i:mob(?:ile)?|phone|cell(?:phone)?(?![ \t]*[A-Za-z]{1,3}[0-9])"
        r"|whatsapp|sms|contact no\.?|contact number|call me|my number)(?![A-Za-z])"
        r"|\+91(?![0-9])|(?<![0-9])0091(?![0-9])",
        re.ASCII,
    ),
}
CONTEXT_FORMAT_BEFORE = 32
CONTEXT_FORMAT_AFTER = 16
# Substrings every word of a format's context contains: (case-sensitive, lower-cased).
CONTEXT_HINTS = {
    "aadhaar": (("UID",), ("aadha", "uidai")),
    "pan": (("PAN",), ("permanent",)),
    "in_mobile": (
        ("+91", "0091"),
        ("mob", "phone", "cell", "whatsapp", "sms", "contact n", "call me", "my number"),
    ),
}
# The shapes every match of a context format has, each ASCII digit written 0, upper-case
# ASCII letter A and space or "-" s: a text without one skips the format before its words
# are looked for (review 1, N2). Found with bytes.translate and find.
CONTEXT_SHAPES = {
    "aadhaar": (b"000000000000", b"0000s0000s0000"),
    "pan": (b"AAAAA0000A",),
    "in_mobile": (b"0000000000", b"00000s00000"),
}
# A character every match of a format contains; a format whose hint is absent is skipped.
HINTS = {"email": "@", "phone": "+", "ssn": "-"}
# Where an international phone number may start (formatted mode reads groups from here).
PHONE_START = re.compile(r"(?<![\w+])\+[1-9]")
# A bare digit run is a card number only with a payment word nearby; separated groups
# (4111 1111 ..., 3782-822463-...) need none. About 10% of 16-digit IDs starting with 4
# pass Luhn and the issuer table.
CARD_CONTEXT = re.compile(
    r"(?<![A-Za-z])(?i:card|credit|debit|visa|master\s?card|amex|american\s+express|discover"
    r"|jcb|diners|union\s?pay|rupay|maestro|cc|ccn|cvv|cvc|payment)",
    re.ASCII,
)
CARD_CONTEXT_BEFORE = 32
CARD_CONTEXT_AFTER = 16

# Issuer prefixes (IIN ranges) for major card networks, with valid lengths.
CARD_RANGES: tuple[tuple[int, int, int, frozenset[int]], ...] = (
    # (prefix digits, low, high, lengths)
    (1, 4, 4, frozenset({13, 16, 19})),  # Visa
    (2, 51, 55, frozenset({16})),  # Mastercard
    (4, 2221, 2720, frozenset({16})),  # Mastercard 2-series
    (2, 34, 34, frozenset({15})),  # American Express
    (2, 37, 37, frozenset({15})),
    (4, 6011, 6011, frozenset({16, 17, 18, 19})),  # Discover
    (3, 644, 649, frozenset({16, 17, 18, 19})),
    (2, 65, 65, frozenset({16, 17, 18, 19})),  # Discover / RuPay
    (4, 3528, 3589, frozenset({16, 17, 18, 19})),  # JCB
    (3, 300, 305, frozenset({14, 15, 16, 17, 18, 19})),  # Diners Club
    (2, 36, 36, frozenset({14, 15, 16, 17, 18, 19})),
    (2, 38, 39, frozenset({16, 17, 18, 19})),
    (2, 62, 62, frozenset({16, 17, 18, 19})),  # UnionPay
    (2, 60, 60, frozenset({16})),  # RuPay
    (2, 81, 82, frozenset({16})),
    (3, 508, 508, frozenset({16})),
)

# ISO 13616 country lengths for IBAN-issuing countries.
# fmt: off
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24,
    "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31,
    "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24,
    "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}
# fmt: on

# Verhoeff tables (dihedral group D5) used by Aadhaar.
# fmt: off
VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
# fmt: on
