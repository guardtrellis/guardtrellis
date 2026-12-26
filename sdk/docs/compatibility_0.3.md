# What changes for callers in 0.3.0 (detection)

`0.3.0` replaces the default detectors. Constructor calls that worked in `0.2.1` still
work, and every result type is unchanged, but the default `SecretScanner()` and
`PIIScanner()` find more, warn on some findings they used to block, and ignore published
documentation examples. To keep the `0.2.1` detectors exactly, pass
`profile="legacy-0.2"` to `SecretScanner` and `PIIScanner`.

The full list of finding codes and their classes is in the
[detector catalogue](detector_catalogue.md). Measured coverage, the known misses and the
false-positive rate on 1.6 million lines of real files are in
[`evaluation/readiness_v2`](../evaluation/readiness_v2/README.md).

## Keeping 0.2.1 behaviour

```python
SecretScanner(profile="legacy-0.2")  # GitHub, AWS key IDs, PEM envelopes only
SecretScanner(connection_strings=True, profile="legacy-0.2")
PIIScanner(profile="legacy-0.2")  # email, phone, SSN only
```

`legacy-0.2` is byte-for-byte the `0.2.1` detection path. It refuses options that did not
exist then (`extended_uris`, `credential_assignments`, `normalize=True`, a non-default
`weak_action`, and the `card`, `iban`, `aadhaar`, `pan` and `in_mobile` formats) instead
of ignoring them. Every frozen evaluation under `evaluation/` selects it explicitly.

## SecretScanner

| What | 0.2.1 | 0.3.0 default |
| --- | --- | --- |
| Formats on by default | GitHub classic and fine-grained, AWS key IDs, PEM private keys | Also OpenAI, Anthropic, Hugging Face, Slack tokens and webhooks, GitLab, npm, PyPI, SendGrid, Telegram, DigitalOcean, Shopify, Azure storage keys, Twilio API keys (with the word Twilio nearby), Stripe live keys (`sk_live_`, `rk_live_`), PostgreSQL, MongoDB, MySQL, Redis and AMQP URIs whose password looks generated, and the weak formats below |
| Weak formats: JWTs, Google API keys, AWS secret keys assigned to `aws_secret_access_key`, Datadog keys assigned to `DD_API_KEY`, generated values assigned to an environment-style name such as `DB_PASSWORD` or `API_TOKEN`, and generated `Authorization: Bearer` tokens | not detected | Reported with `weak_action` (WARN by default) when nothing stronger is in the text; any strong finding decides the action for all |
| Disguises | none | Matched again in a normalised view (NFKC; format, combining and control characters and terminal colour codes removed; `\u`, `\U`, `\x`, `\u{}` escapes, `%XX` and numeric HTML references decoded) and inside base64 (wrapped lines joined, URL-safe, nested once, UTF-16LE). Spans always refer to the original text |
| A private-key header without its footer | covered to the end of the input | covered to the end of the base64 body that follows it (the footer is searched for 16,384 characters) |
| A private-key footer that also appears inside the body | covered to the first footer | covered to the last footer before the next header (searched for 16,384 characters) |
| A private-key header that is a code constant (`"-----BEGIN RSA PRIVATE KEY-----"`) or `...` with no key material after it | blocked | not reported |
| Published examples, matched as whole values only: AWS's documented key IDs (`AKIA` + 9 + `EXAMPLE`) and secret keys, the jwt.io token, Stripe's documented test key, Slack's zero-ID webhook, and tokens whose whole variable part is `x` (`ghp_xxxx...`) | blocked | not reported; a real token with `EXAMPLE` or x's attached is still reported |
| An internal error while scanning | raised to `Guard`, which recorded `scanner_error` | returned as `Action.ERROR` with `scanner_error` (the same `Guard` result) |

New, all optional:

- `weak_action` (`WARN`, `REDACT` or `BLOCK`; default `WARN`).
- `extended_uris` (MySQL/MariaDB, Redis, AMQP URIs with a password; requires `BLOCK`).
- `credential_assignments` (literal values after `password=`, `secret:`, `api_key=`,
  `Bearer` and kin, with code, code references, placeholders, word phrases with a
  placeholder or credential word (`test-api-key`), a placeholder word with a weak
  remainder (`password123`) and low-entropy values skipped; passphrases such as
  `correct-horse-battery-staple` are reported; weak).
- `normalize` (default on; `False` scans only the raw text).
- `profile` (`"default"` or `"legacy-0.2"`).

### A finding without a span

When the base64 pass runs out of its work budget (more than 256 encoded runs that decode
to text, or 1 MB decoded), `SecretScanner` adds `coverage_partial_encoded` with
`start` and `end` set to `None`. On its own it makes the result `WARN`; next to other
findings it rides along with their action. `Finding.start` and `Finding.end` were always
typed `int | None`, but code that assumed a span on every secret finding should check.

## PIIScanner

| What | 0.2.1 | 0.3.0 default |
| --- | --- | --- |
| Default formats | email, phone, SSN | also `card` (issuer prefix and Luhn) and `iban` (country length and mod-97) |
| A bare 13 to 19 digit run that passes the card checks | not a format | a card only with a payment word (card, visa, cc, cvv, ...) within 32 characters before or 16 after; grouped numbers (`4xxx xxxx ...`) need none |
| Opt-in formats | none | `aadhaar` (Verhoeff), `pan`, `in_mobile`; since the detection boost the default also reads them with their word nearby (`Aadhaar`, `PAN`, `mobile`...), and `formats=[...]` reads the bare shapes |
| Disguises | none | Matched again in the same normalised view as secrets: `mira\u0040corp.io`, `mira%40corp.io`, a zero-width space inside an address, fullwidth digits and no-break spaces in a formatted phone number |
| Published test cards (`4242 4242 4242 4242`, ...) and example IBANs (`GB82 WEST ...`) | n/a | not reported |
| `formats=` default | `("email", "phone", "ssn")` | `None`, meaning the profile's defaults |

Outcomes that change for existing inputs, from this repository's tests:

- A literal escape left in decoded text is now read: `casey\u0040example.org` is redacted
  as an e-mail by the decoded-query and decoded-contact recipes.
- `+1\u00a0202\u00a0555\u00a00123` (no-break spaces), `+1\u200b2025550123` (a zero-width space) and fullwidth-digit numbers
  match `phone_mode="formatted"` in full (they normalise to a supported grammar). Shapes
  that normalise to an unsupported grammar still produce no finding, never a prefix.
- The `InvisibleScanner` result is unchanged.

## Codes and classes

New finding codes: one per new format (`secret_openai_api_key`, `secret_jwt`, ...),
`secret_encoded_<format>` for formats found inside base64, `pii_card`, `pii_iban`,
`pii_aadhaar`, `pii_pan`, `pii_in_mobile`, the URI codes `secret_mysql_uri`,
`secret_redis_uri`, `secret_amqp_uri`, and `coverage_partial_encoded`.
`guardtrellis.detectors.finding_class(code)` maps any code to its decision-table class.

## Limits that did not change, now documented

Connection-string and Stripe detection still refuse input over 100,000 characters
(`connection_string_limit_exceeded`, `stripe_key_limit_exceeded`), whatever the caller's
`max_chars`. An engine that scans larger text must chunk it
(`guardtrellis.detectors.MAX_CHUNK_CHARS`) with an overlap of at least
`guardtrellis.detectors.MAX_MATCH_CHARS` so a bounded match stays whole in some chunk.

## Cost

One scan of 100,000 characters through every secret family, every PII format and the
invisible scanner, on text that exercises the normalised view (escapes, percent and HTML
references, characters NFKC changes), takes about 106 ms on Python 3.12 and 65 ms on
Python 3.13 on a developer machine (`evaluation/readiness_v2/run.py` records it as
`scan_ms_per_100k`). The 60 ms budget in `gates/thresholds.toml` is WS1.4b's gate. The SDK
suite's regression guard does not depend on the machine: timed in turns in one process,
one view build may cost at most 0.55 of a `normalize=False` scan of the same text, and the
full scan at most 1.5 times a fixed reference workload that is not SDK code. On Python
3.12 a view twice as slow, or a scan made about 1.5 times as slow anywhere, fails; 300 ms
of CPU time per 100,000 characters fails outright. Earlier figures (60 and 47 ms on a
faster machine) left out building the view: a per-thread cache reused it for repeated
scans of one string, and kept that string alive after the scan.

Each scanner now builds its own normalised view and keeps nothing once its scan returns.
Inside a `with shared_views():` block (`guardtrellis.scanners`) the secret and PII
scanners of one Guard run share a view, and the block drops it when it ends; that saves
about 5 ms per 100,000 characters on Python 3.13 and 10 ms on 3.12, and is for an engine
to wrap its run in. 1 MB of input that folds character by character (tag characters)
peaks at about 16 MB. Adversarial input stays linear.
