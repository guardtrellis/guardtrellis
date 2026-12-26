# Limitations and trust boundaries

GuardTrellis is a library running **inside your application process**. Its checks
operate on text you explicitly pass in. It is not a firewall, agent runtime, authorization
service, compliance certification, prompt-injection solution, factuality checker, or
sandbox. The [compatibility promise](compatibility.md) covers the documented API; it does
not expand detection coverage or certify safe execution. This is an independent Python
implementation; no Dart implementation was copied.

The server-to-provider boundary is the relevant boundary when used in a Python backend.
Client input has already left the end user's device before server-side redaction. Input
validation cannot undo earlier network transfer, logging, tracing, or storage. Output
checks run before Guard returns a complete response, but cannot undo side effects inside
the callback or data captured by provider instrumentation. There is no streaming API.

## Detector coverage

This section describes the `0.2.1` detectors, which `profile="legacy-0.2"` keeps. The
`0.3.0` default profile adds formats, a normalised view, a base64 pass and documented-example
controls: see [what changes in 0.3.0](compatibility_0.3.md), the
[detector catalogue](detector_catalogue.md) and the
[known misses](../evaluation/readiness_v2/known_misses.md).

- PII: pragmatic ASCII email addresses with a dotted domain, contiguous international
  `+` phone numbers containing 8–15 digits by default, and hyphenated US SSN shapes
  (excluding invalid area/group/serial zero ranges and 666/9xx area ranges). The explicit
  [`phone_mode="formatted"` option](formatted_phone.md) adds single ASCII spaces/hyphens
  and one separated, balanced digits-only parenthesized group. It keeps literal `+`, a
  nonzero first digit, and 8–15 ASCII digits. No name/address recognition, ID issuance
  checks, internationalized email, national phone formats, extensions, dotted phone
  formats, Unicode digits, NBSP/zero-width separator handling, or verbal obfuscation
  coverage. Country codes, number allocation, and ownership are not validated.
  Email-shaped code and non-phone numeric identifiers can produce false positives;
  a signed integer can be indistinguishable from a phone shape. Strings are not normalized.
  Malformed separators/parentheses and excessive digits in the supported ASCII
  digit/group syntax produce no phone finding instead of a shorter contiguous-prefix
  match. This permits unmatched text under a phone-only policy; it does not block
  malformed phone fields. Excluded forms such as extensions and NBSP/zero-width
  separators can still receive partial redaction with a suffix left untouched.
  REDACT does not establish that the complete unsupported form was protected.
- Secrets: classic GitHub `gh[pousr]_` plus 36 alphanumerics; `github_pat_` plus 82
  alphanumeric/underscore characters; AWS `AKIA`/`ASIA` plus 16 uppercase alphanumerics;
  and PEM private-key envelopes (generic, RSA, EC, DSA, OpenSSH, encrypted). These are
  signatures, not live-credential verification. An AWS access-key ID is an identifier,
  not the secret component, but it is deliberately flagged. Unknown vendor formats,
  arbitrary passwords, generic bearer tokens, encodings, and changed token lengths can
  be missed. Incomplete PEM envelopes cover the rest of the string when redacted.
- Connection URIs: the explicit [`connection_strings=True` option](connection_strings.md)
  adds BLOCK-only PostgreSQL/MongoDB userinfo and PostgreSQL query-password detection.
  It conservatively blocks nonempty masks/placeholders and password-bearing malformed
  syntax without checking driver validity or credential use. Empty values and unsupported
  forms add no URI finding. PostgreSQL keyword/value, SQL Server/ODBC, JDBC, other schemes,
  MongoDB query-only password fields, aliases, repeated decoding and generic URL secrets
  remain outside scope. Whitespace and matching enclosing quote/backtick contexts bound
  candidates; unwrapped or other quote types, apostrophes, commas and adjacent punctuation
  are retained. Nested or delimiter-free concatenated schemes inside an earlier candidate
  are not rescanned. These choices can cause intentional false positives and exact-span
  differences in raw JSON. The opt-in enforces private input,
  candidate-length and candidate-count limits even on direct scanner calls or when
  `Guard.max_chars` is larger. Budget overflow is an ERROR with no checked output.
- Stripe account keys (0.2.1 source): explicit [`stripe_keys=True`](stripe_keys.md)
  selects only secret/restricted test/live shapes with 10–247 ASCII alphanumeric suffixes
  and exact ASCII delimiters. SDK `0.2.0` does not accept the option; check
  [PyPI](https://pypi.org/project/guardtrellis/) for availability. Publishable prefixes add
  no Stripe finding; well-shaped documentation/placeholders can still be false positives.
  Malformed shapes within the work budget produce no Stripe finding. Unsupported masked,
  split, Unicode, encoded, webhook/organization/prod and other-vendor forms can be missed or
  only partly redacted. No credential validity, implicit JSON decoding or normalization.
  Enabled input/candidate/attempt budgets can cause ERROR even with a larger Guard limit;
  ERROR withholds checked output and is not a successful detection. Existing earlier
  scanner findings/revision traces can remain. Rejection cannot undo earlier side effects.
- Invisible characters: Unicode categories Cc/Cf, excluding tab, CR, and LF. Default
  WARN permits content. Joiners, non-joiners, and bidirectional controls can serve
  legitimate languages or emoji. REDACT removes them and can damage meaning or display.
  Homoglyphs, combining marks, and variation selectors are not comprehensively detected.
- Literal policies: substring matching, not semantic interpretation or word boundaries.
  Optional case-insensitivity folds ASCII A–Z only, preserving offsets. Obfuscation,
  Unicode confusables, and paraphrases can evade a policy. Arbitrary regex is unsupported.
- JSON/schema: structural validity does not establish factual correctness, safe URLs,
  safe commands, or harmless values. Schemas are trusted developer configuration.
  Schema traversal has a fixed work budget, but individual keywords can still consume
  substantial CPU despite regex restrictions and text/depth limits. Use appropriate
  `additionalProperties`, lengths, enums, and numeric constraints; an empty schema
  deliberately accepts all structurally valid data.
- Tool validation: names and argument structure complement execution-time identity,
  permissions, resource constraints, and approvals. An allowed, schema-valid tool call
  can still be dangerous or unauthorized. GuardTrellis executes no tools.

`SecretScanner` and `PIIScanner` also read the common escapes in a text (`\u0040`, `%40`)
since 0.3.0; `LiteralScanner` and `legacy-0.2` inspect only the actual characters passed to
them. Tool argument text scanners likewise see JSON text.
For semantic PII checks on structured values, decode and validate each relevant value
before reserializing and performing the final tool/schema check. Do not assume scanning
serialized JSON catches every escaped or encoded sensitive value.
The [decoded-query recipe](decoded_query.md) demonstrates this handoff for one bounded
`search.query` string through the existing public APIs. It does not add recursive scanning,
normalization, repeated escape decoding, or broader detector coverage.
Its explicit `query_guard` hook can select formatted phones after decoding, as shown in
the [formatted-phone guide](formatted_phone.md#escaped-json-and-application-recipes).
The fixed-policy contact helper retains contiguous-phone detection until the owning
application deliberately changes its policy.

Ordering matters: redaction can obscure signals that a later scanner would have seen.
Put blocking policies before redactors when they must see the original content. WARN is
a deliberate allow-with-signal policy. Unconfigured stages permit bounded content.
Applications must inspect result actions and consume checked text/arguments, not reuse
the original payload. No probabilistic safety score or automatic PII rehydration is offered.

## Privacy and operations

Built-ins make no network calls, emit no logs, store no request history, and omit text and
replacement strings from reprs. `diagnostics()` is the supported metadata-only logging
interface. The normal text/argument properties intentionally contain deliverable data;
`dataclasses.asdict`, arbitrary serialization, debugger locals, memory dumps, and application
logs can expose it. Object repr suppression is not encryption or secure memory erasure.
Custom scanner names/codes must be static metadata, never raw content. Offsets/lengths can
themselves reveal information. Do not log diagnostics where even such metadata is sensitive.

Tool return values are a separate boundary from tool argument validation. Use an explicit
`Stage.RETRIEVAL` check before inserting returned text into state, composing another prompt,
or invoking another consumer, and pass only `require_text()` onward. The
[tool-result handoff recipe](tool_result_handoff.md) demonstrates that ordering with current
public APIs. Direct callbacks, caches, logging, tracing, and fallbacks that reuse the raw
return can bypass it. The check cannot undo execution side effects or earlier data capture.
Plain-text scanning does not recursively validate structured or non-text tool results.

Custom scanners and callbacks are trusted code and may send data elsewhere. Libraries
cannot prevent their side effects. Framework logging can precede validation. The FastAPI
example hides request-validation echoes but is not a hardened service: add authentication,
request-body limits at ingress, concurrency controls, and appropriate deployment safeguards.
The LangGraph example validates before initial graph state and before generated output is
returned to state; it uses no checkpointer and disables tracing during its demo invocation.
Moving checks into a graph after sensitive state is captured would be too late.
The optional [OpenAI](openai.md), [Azure](azure_openai.md), and [Gemini](gemini.md) examples
default to HTTP mocks.
Their live paths send only checked input to the provider and check complete output,
with explicit timeouts and no
automatic retries; provider processing/billing and external instrumentation remain outside
Guard's control. One [Gemini live smoke](gemini.md#recorded-live-smoke-2026-09-26) passed;
OpenAI and Azure remain mock-verified only. Evidence for one API/model does not verify others.

See [async execution limitations](api.md#limits-and-asynchronous-work), the
[bounded resource measurements and host controls](resource_limits.md), and the retained
failures in the [synthetic evaluation](../evaluation/REPORT.md). Local tests and synthetic
measurements establish observed behavior only. Independent evaluation, production workload
testing, broader format coverage, and additional live integrations remain future work.
