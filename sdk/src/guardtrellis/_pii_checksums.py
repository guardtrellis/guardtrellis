"""Checksum validators that keep numeric PII shapes from matching arbitrary numbers."""

from __future__ import annotations

from .detectors.pii import CARD_RANGES, IBAN_LENGTHS, VERHOEFF_D, VERHOEFF_P

# Tables live in guardtrellis.detectors.pii; the private names stay importable.
_CARD_RANGES = CARD_RANGES
_IBAN_LENGTHS = IBAN_LENGTHS
_D = VERHOEFF_D
_P = VERHOEFF_P


def _digits(text: str) -> str:
    return "".join(c for c in text if "0" <= c <= "9")


def luhn_ok(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = ord(char) - 48
        if position % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def card_ok(text: str) -> bool:
    digits = _digits(text)
    if len(set(digits)) < 2:
        return False
    for width, low, high, lengths in _CARD_RANGES:
        if len(digits) in lengths and low <= int(digits[:width]) <= high:
            return luhn_ok(digits)
    return False


def iban_ok(text: str) -> bool:
    compact = text.replace(" ", "")
    if _IBAN_LENGTHS.get(compact[:2]) != len(compact):
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for char in rearranged:
        value = str(ord(char) - 55) if char.isalpha() else char
        for digit in value:
            remainder = (remainder * 10 + ord(digit) - 48) % 97
    return remainder == 1


def verhoeff_ok(digits: str) -> bool:
    check = 0
    for position, char in enumerate(reversed(digits)):
        check = _D[check][_P[position % 8][ord(char) - 48]]
    return check == 0


def aadhaar_ok(text: str) -> bool:
    digits = _digits(text)
    return len(digits) == 12 and len(set(digits)) > 2 and verhoeff_ok(digits)
