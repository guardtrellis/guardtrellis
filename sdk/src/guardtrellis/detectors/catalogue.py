"""Detector catalogue: the decision-table finding class of every code the SDK can emit.

docs/spec/decision-table.md decides what happens to a finding by its class. This module
says which class each finding code belongs to; sdk/docs/detector_catalogue.md lists the
same mapping for people, and a test keeps the two, and every code the SDK emits, in step.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from . import pii, secrets

FINDING_CLASSES: Final[tuple[str, ...]] = (
    "secret",
    "secret_weak",
    "pii",
    "invisible",
    "sensitive_path",
    "coverage_partial",
    "over_cap",
    "scan_error",
)

# Opt-in families whose matching lives in _connection_strings.py and _stripe_keys.py.
URI_CODES: Final = (
    "secret_postgresql_uri",
    "secret_mongodb_uri",
    "secret_mysql_uri",
    "secret_redis_uri",
    "secret_amqp_uri",
)
STRIPE_CODES: Final = (
    "secret_stripe_secret_test",
    "secret_stripe_secret_live",
    "secret_stripe_restricted_test",
    "secret_stripe_restricted_live",
)
# Names the encoded pass can report as secret_encoded_<name>.
_ENCODED_NAMES = (*secrets.CORE, *secrets.PREFIXED, *secrets.CONTEXTUAL, "private_key")
_ENCODED_WEAK_NAMES = tuple(secrets.WEAK)

# The SDK could not finish or could not scan: bad input, internal error, a size limit
# hit, invalid JSON, a hook event it could not read or a disallowed tool. Every blocking
# policy fails closed on these.
SCAN_ERROR_CODES: Final = (
    "invalid_text_type",
    "text_limit_exceeded",
    "scanner_error",
    "scanner_timeout",
    "scan_budget_exceeded",
    "callback_error",
    "callback_timeout",
    "connection_string_configuration_error",
    "connection_string_limit_exceeded",
    "stripe_key_limit_exceeded",
    "json_invalid",
    "json_non_finite",
    "json_duplicate_key",
    "json_too_deep",
    "json_object_required",
    "json_schema_mismatch",
    "json_schema_work_limit",
    "tool_not_allowed",
    # A hook event GuardTrellis could not read (over 16 MiB), parse (not valid JSON,
    # nested deeper than hooks._json.MAX_DEPTH) or take (the wrong shape, an unknown
    # event): the hook CLI's scan errors.
    "event_too_large",
    "event_invalid_json",
    "event_too_deep",
    "event_bad_shape",
    "event_unknown",
    # The hook's internal deadline passed before a decision, or the hook itself failed
    # (cli/hook.py).
    "deadline_exceeded",
    "internal_error",
    # The engine's masking pass past the finding cap hit its bound (guard.MAX_MASKED_FINDINGS).
    "mask_limit_exceeded",
)


def _build() -> dict[str, str]:
    table: dict[str, str] = {}

    def add(codes: object, finding_class: str) -> None:
        assert finding_class in FINDING_CLASSES
        for code in codes:  # type: ignore[attr-defined]
            assert code not in table, code
            table[code] = finding_class

    # High-confidence formats, including Twilio with its keyword and private keys.
    add((f"secret_{name}" for name in (*secrets.CORE, *secrets.PREFIXED)), "secret")
    add((f"secret_{name}" for name in secrets.CONTEXTUAL), "secret")
    add(("secret_private_key",), "secret")
    add(URI_CODES, "secret")
    add(STRIPE_CODES, "secret")
    add((f"secret_encoded_{name}" for name in _ENCODED_NAMES), "secret")
    # A caller's own blocked literal (LiteralScanner) is treated like a credential.
    add(("literal_match",), "secret")
    # Weaker evidence: JWTs, Google API keys and keyword-anchored assignments.
    add((f"secret_{name}" for name in (*secrets.WEAK, *secrets.ASSIGNMENTS)), "secret_weak")
    add((f"secret_encoded_{name}" for name in _ENCODED_WEAK_NAMES), "secret_weak")
    add((f"pii_{name}" for name in pii.PATTERNS), "pii")
    add(("invisible_control",), "invisible")
    add(("coverage_partial_encoded",), "coverage_partial")
    add(("coverage_partial_json",), "coverage_partial")
    # Past the finding cap: the 0.2.1 error, and the engine's marker after the capped list.
    add(("finding_limit_exceeded", "over_cap"), "over_cap")
    add(SCAN_ERROR_CODES, "scan_error")
    return table


CLASS_BY_CODE: Final[Mapping[str, str]] = MappingProxyType(_build())


def finding_class(code: str) -> str:
    """The decision-table class of a finding code.

    An unknown code falls back by prefix (``secret_`` to ``secret``, ``pii_`` to ``pii``)
    and otherwise to ``scan_error``, so a code added without a catalogue entry still
    fails closed in every blocking policy.
    """
    known = CLASS_BY_CODE.get(code)
    if known is not None:
        return known
    if code.startswith("secret_"):
        return "secret"
    if code.startswith("pii_"):
        return "pii"
    return "scan_error"
