# Control coverage and evidence

Snapshot: 2026-11-26. The
[`0.1.10` release](https://github.com/sahilmathur254/guardtrellis/releases/tag/v0.1.10) added
schema-work limits, discarded async exception cleanup and release-artifact/build hardening.
The local policy CLI and frozen detector/delivery evaluation shipped in `0.1.9`.
Explicit connection-URI detection shipped in `0.1.8` while preserving default scanner rules.
The Gemini example's explicit continuation control shipped in `0.1.7`; applications with copied
examples must adopt that code separately. See the [changelog](https://github.com/guardtrellis/guardtrellis/blob/main/CHANGELOG.md) and
[package availability](https://pypi.org/project/guardtrellis/).

The `0.1.11` source includes evaluation and mapping documentation without SDK
behavior or detector changes. Check package availability separately; see the
[0.1.11 upgrade note](https://github.com/guardtrellis/guardtrellis/blob/main/CHANGELOG.md#0111) and [release gates](releasing.md).

The bounded [#35 retrieval/tool research](#retrieval-and-tool-trust-boundary-evidence)
merged through [PR #91](https://github.com/sahilmathur254/guardtrellis/pull/91) and was
accepted as completed research on 2026-11-05. Its evidence is part of the
[`0.1.12` release](https://github.com/sahilmathur254/guardtrellis/releases/tag/v0.1.12). The
[0.1.12 upgrade note](https://github.com/guardtrellis/guardtrellis/blob/main/CHANGELOG.md#0112) describes the separate dependency maintenance;
the retained research baseline still describes SDK `0.1.11`.

The accepted [Gemini SDK 3 migration](google_genai3_migration_design.md) and
[#96 implementation](https://github.com/sahilmathur254/guardtrellis/issues/96) merged in
[PR #97](https://github.com/sahilmathur254/guardtrellis/pull/97) and shipped in the
[`0.2.0` release](https://github.com/sahilmathur254/guardtrellis/releases/tag/v0.2.0) on
2026-11-09, preserving core behavior. At the implementation-merge commit
`153f73decef033fada78ae499d181bedbd289725`,
[native Linux/macOS/Windows CI](https://github.com/sahilmathur254/guardtrellis/actions/runs/42618484210)
passed constrained minimum-pair and locked profiles, blocked-socket HTTPX2 construction,
request/environment/privacy/cleanup regressions and fresh Gemini-only distribution checks.
[Python/Actions CodeQL](https://github.com/sahilmathur254/guardtrellis/actions/runs/42618483212)
completed with zero results and no errors or warnings. See the
[Gemini verification record](gemini.md#verification-status) for version/profile scope.
The release record provides the later closeout/publication evidence. The dated SDK 2
live smoke below is preserved and does not validate the SDK 3 path.

The optional [retrieval-check metrics recipe](observability.md) completed #101 through
[PR #103](https://github.com/sahilmathur254/guardtrellis/pull/103). Its exact-merge
[native CI](https://github.com/sahilmathur254/guardtrellis/actions/runs/44089985507) and
[processed Python/Actions CodeQL](https://github.com/sahilmathur254/guardtrellis/actions/runs/44089985635)
passed at `c6e9b84cf377ac3f2c9596c2770909964f5ea680`. This is merged source evidence,
separate from package publication or a general guarantee about host-owned telemetry.

The `0.2.1` source adds the opt-in [Stripe account-key policy](stripe_keys.md), implemented
under [#110](https://github.com/guardtrellis/guardtrellis/issues/110) and merged through
[PR #113](https://github.com/guardtrellis/guardtrellis/pull/113) at
`9087fdb97dce3ae60b527e5dbbca11848cecb622`. All 17 active PR checks passed, including the
[native matrix](https://github.com/guardtrellis/guardtrellis/actions/runs/45613735598) and
[processed Python/Actions CodeQL](https://github.com/guardtrellis/guardtrellis/actions/runs/45613735643).
The [retained comparison](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/stripe_keys/README.md#110-implementation-comparison)
keeps its original 0.2.0 source version and explicitly separates supported contracts,
false positives, unsupported misses, partial protection and expected limit errors.
SDK `0.2.0` does not include this option; consult PyPI for published availability.
PR validation, final release-candidate/main checks and index publication are separate evidence.

These matrices connect configured behavior to implementation, regression cases and
retained evidence. Tests describe the checked contracts; consult the relevant CI run
for execution status. Historical reports retain their own source versions, hashes,
policies and platforms. None is a general accuracy estimate or proof of host enforcement.

## Detection and structured values

| Configured boundary | Source and evidence | Coverage limits and application choices |
| --- | --- | --- |
| `PIIScanner()` redacts selected ASCII email, contiguous international `+` phone and hyphenated US SSN shapes. `formats` selects the families. | [Implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/scanners.py), [format/benign tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_scanners.py), [retained Unicode challenge](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/challenges/unicode_pii_v1/REPORT.md). | No name, address or credit-card detection; no identifier issuance, phone ownership or comprehensive de-identification. Default phones can match only a prefix of an unsupported formatted value. |
| `phone_mode="formatted"`, added in `0.1.6`, accepts bounded ASCII groups: literal `+`, 8–15 digits with a nonzero first digit, single spaces/hyphens and at most one separated parenthesized digit group. | [Grammar and exclusions](formatted_phone.md), [complete-span/default-preservation tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_formatted_phone.py), [retained comparison](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/formatted_phone/baseline_0.1.6/REPORT.md). | Malformed separators/parentheses and excessive digits in this ASCII grammar produce no phone finding, rather than a shorter prefix finding or automatic rejection. Excluded forms such as extensions and NBSP/zero-width separators can still receive partial redaction. Country validity and signed-integer ambiguity remain unresolved. |
| `SecretScanner()` blocks selected GitHub token signatures, AWS access-key IDs and PEM private-key envelopes. | [Implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/scanners.py), [signature/envelope tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_scanners.py), [retained misses](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/REPORT.md#retained-failures-and-false-positive-challenges). | A match does not verify a live credential. Arbitrary passwords, generic bearer tokens, changed lengths and encodings can be missed. An AWS access-key ID is not its secret component. |
| `SecretScanner(connection_strings=True)`, released in `0.1.8`, adds BLOCK-only PostgreSQL/MongoDB userinfo and PostgreSQL query passwords. | [Grammar and limits](connection_strings.md), [implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/_connection_strings.py), [scanner/delivery tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_connection_strings.py), [opt-in comparison](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/connection_strings/OPT_IN.md), [bounded probes](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/connection_strings/resources.py). | Explicit opt-in; defaults stay unchanged. Complete URI findings coexist with overlapping token findings. Placeholder/mask and malformed-URI false positives are intentional. No driver/credential validation, network access, generic URL secrets, implicit JSON decoding or selective redaction. Private work limits can produce ERROR even with a larger Guard input limit. |
| `SecretScanner(stripe_keys=True)`, added in the `0.2.1` source, selects secret/restricted test/live Stripe account-key shapes. | [Grammar/limits](stripe_keys.md), [implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/_stripe_keys.py), [regressions](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_stripe_keys.py), [frozen development evaluation](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/stripe_keys/README.md), [merged #113 validation](https://github.com/guardtrellis/guardtrellis/pull/113). | Explicit opt-in; SDK `0.2.0` does not accept it. Check package availability separately. Exact ASCII maximal candidates, current-revision spans and private work budgets; no validity, webhook/organization-key, encoded/obfuscated or general secret coverage. Publishable prefixes never exempt independent findings. Contextual false positives, unsupported misses, partial redactions and ERROR remain separate. PR, release-candidate and publication evidence retain their own revisions. |
| `InvisibleScanner()` warns on Unicode Cc/Cf except tab/CR/LF; `LiteralScanner` matches configured substrings with optional ASCII case folding. | [Implementations](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/scanners.py), [joiner/literal/offset tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_scanners.py), [Unicode challenge](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/challenges/unicode_pii_v1/REPORT.md). | WARN permits unchanged delivery. Joiners can be legitimate; removing them can damage text. Literal matches do not establish semantic prompt-injection detection, Unicode normalization or regex support. |
| `JSONScanner` checks strict JSON and an optional constrained Draft 2020-12 schema. Duplicate keys, non-finite values and excess nesting are rejected; `0.1.10` adds a per-scan traversal budget. | [Parser/schema implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/json_check.py), [strict parsing/schema tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_json_tools.py), [work-budget tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_schema_work.py), [API contract](api.md#json-and-tool-calls). | Schemas are trusted configuration, references are document-local, regex keywords are disallowed and `format` is only an annotation. Valid inputs can exceed 10,000 keyword dispatches/evolutions and return ERROR; this is not an individual-keyword CPU deadline. Valid JSON does not establish safe values, commands or URLs. Text scanners still inspect serialized characters. |
| The decoded-query (`0.1.3`) and decoded-contact (`0.1.5`) recipes check selected strings after one JSON decode, then rebuild and revalidate the checked call. | [Query helper](https://github.com/guardtrellis/guardtrellis/blob/main/examples/decoded_query.py) and [tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_decoded_query_example.py); [contact helper](https://github.com/guardtrellis/guardtrellis/blob/main/examples/decoded_contact.py), [tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_decoded_contact_recipe.py) and [retained comparison](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/decoded_contact/baseline_0.1.5/REPORT.md). | Application-owned fixed schemas, not a shared recursive SDK API. No key scanning, repeated decoding or general nested traversal. The contact helper checks secrets across both fields before PII and retains its fixed contiguous-phone policy. Decoded offsets are not wire-text offsets. |

## Delivery and operations

| Configured boundary | Source and evidence | Coverage limits and host responsibilities |
| --- | --- | --- |
| The CLI added in `0.1.9` selects one fixed secrets/privacy policy and text stage, with explicit bounded file/stdin ingress and metadata/checked-text output. | [CLI guide](cli.md), [implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/_cli.py), [transport/policy tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_cli.py), [URI handoff tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_cli_connection_strings.py), [strict CI consumer](https://github.com/guardtrellis/guardtrellis/blob/main/examples/cli_ci.py), [installed smokes](https://github.com/guardtrellis/guardtrellis/blob/main/scripts/smoke_dist.py). | [#78](https://github.com/sahilmathur254/guardtrellis/issues/78) tracks native CI/review evidence. No detector expansion, implicit JSON decode, input rewrite or hard process deadline. REDACT exits zero; checked stdout must be discarded on nonzero. TTY output is rejected; subsequent rendering and shell redirection remain host concerns. |
| `Guard.run` / `arun` check input before the callback and complete output before delivery. BLOCK/ERROR withhold that boundary's text; accepted data is obtained through `require_text()`. | [Guard implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/guard.py), [delivery/order/rejection tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_guard.py), [policy/delivery baseline](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/policy_combinations/baseline_0.1.2/REPORT.md). | Configure every required stage: `Guard()` has no implicit scanners. WARN permits delivery; REDACT permits transformed text. Consume checked values instead of originals. There is no streaming API, and output checks cannot undo callback side effects. |
| `ToolGuard` checks exact tool names, JSON syntax/object type, configured argument text policies, then the edited schema. `require_call()` exposes only accepted pairs. | [ToolGuard implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/tools.py), [schema/redaction tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_json_tools.py), [async handoff tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_async_tools.py); #35 [R05/R07 outcomes](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/baseline_0.1.11/REPORT.md) and [rejection-order regressions](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tool_policy_evaluation.py#L113). | It does not execute or authorize tools. The application must authorize the final checked pair and avoid later mutation; returned argument dictionaries are not revalidated after caller edits. Escaped sensitive values need explicit decoded handling. R05 rejects an extra property; it establishes no network or SSRF control. |
| The `0.1.4` tool-result recipe checks returned text at RETRIEVAL before state insertion or the next consumer. | [Recipe](https://github.com/guardtrellis/guardtrellis/blob/main/examples/tool_result_handoff.py), [no-dispatch/state/privacy tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_tool_result_handoff_example.py), [handoff guide](tool_result_handoff.md); #35's separate scripted [R11/R12 pattern/delivery checks](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tool_policy_evaluation.py#L127) and [workflow](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/workflow.py). | Tool argument validation does not check the return value. This recipe covers plain text, not arbitrary structured results. Earlier logs, caches, execution and raw-value fallback paths remain application responsibilities. R03 retains instruction-like return text as an explicit semantic limitation. |
| The merged optional metrics recipe observes only the synchronous RETRIEVAL scan, preserving `scan -> require_text -> consume`. | [Source recipe](https://github.com/guardtrellis/guardtrellis/blob/main/examples/tool_result_metrics.py), [fault/export privacy regressions](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_tool_result_metrics.py), [fresh dependency-profile checker](https://github.com/guardtrellis/guardtrellis/blob/main/scripts/check_observability_profile.py), [guide and verification status](observability.md), [accepted #48 contract](observability_design.md). | Disabled by default; optional source-checkout group, not a new installed API. The controlled in-memory demonstration has a complete static Resource/scope/metric/data-point allowlist and empty exemplars. Arbitrary host providers own other metadata, destinations, latency and lifecycle. #101 completed through #103 with exact-merge native CI and CodeQL evidence in the guide; package publication is separate. No spans, payload capture or detector-accuracy claim. |
| Guard bounds Python character counts and per-scanner findings/edits. Async waits apply separately to each scanner/callback. After Guard returns timeout ERROR, late results cannot release checked data. | [API limits](api.md#limits-and-asynchronous-work), [timeout/cancellation tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_guard.py), [async tool tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_async_tools.py), [resource evidence](resource_limits.md). | Character limits are not ingress-byte/token limits. Sync calls have no deadline. Cancellation cannot forcibly stop threads, remote requests or event-loop-blocking code; blocking the event loop can delay timeout handling and allow a result after the configured interval. The host owns admission, concurrency, provider timeouts and process containment. |
| Built-ins perform local checks without network calls, application logging or a request store. `diagnostics()` and built-in reprs omit payload text; `0.1.10` drains discarded Guard-owned async failures and returned Futures/Tasks. | [Result implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/models.py), [error/privacy tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_guard.py), [async cleanup regressions](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_async_cleanup.py), [privacy and operations](limitations.md#privacy-and-operations). | Accepted text/arguments remain payload-bearing properties. Metadata includes offsets/counts; repr suppression is not secure erasure. Arbitrary background work remains caller-owned. Custom scanners, callbacks, provider SDKs, tracing, debuggers and host logs need their own controls. |
| Optional OpenAI/Azure/Gemini examples pass checked input across mocked HTTP boundaries and check complete output. The Gemini example disables automatic continuation as of `0.1.7`. | [OpenAI tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_openai_example.py), [Azure tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_azure_openai_example.py), [Gemini HTTP tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_gemini_example.py), [Gemini implementation](https://github.com/guardtrellis/guardtrellis/blob/main/examples/gemini_app.py). | Callback counts alone do not prove HTTP request counts. OpenAI/Azure are mock-verified; the [dated Gemini live smoke](gemini.md#recorded-live-smoke-2026-09-26) used older source/SDK versions. The continuation regression is mocked, not a new live trial. Provider retention, billing and side effects remain outside Guard's control. |
| The merged `0.2.0` Gemini migration uses HTTPX2 for both mocked requests and unmocked client construction, static conflicting-backend rejection and synchronous cleanup. | [Accepted contract](google_genai3_migration_design.md), [migration guide](gemini.md#sdk-3-migration-for-020), [adapter regressions](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_gemini_example.py), [constrained profile checker](https://github.com/guardtrellis/guardtrellis/blob/main/scripts/check_gemini_profile.py), [isolated distribution checks](https://github.com/guardtrellis/guardtrellis/blob/main/scripts/smoke_dist.py), [pinned native verification](gemini.md#verification-status). | The 0.2.0 release record supplies publication evidence. Pinned minimum-pair and lock profiles assert actual versions; all-extras success alone cannot establish a Gemini-only installation. The sync context does not close the unused async client. No new live-provider, certificate-deployment, billing or availability evidence is claimed. |

## Selected OWASP 2025 mitigation mapping

This partial mapping supports [#46](https://github.com/sahilmathur254/guardtrellis/issues/46).
It uses OWASP LLM Top 10 **2025** guidance for
[LLM02:2025 Sensitive Information Disclosure](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/blob/99f4395589bdbd120ae961f9cd179e79d7f9b27f/2_0_vulns/LLM02_SensitiveInformationDisclosure.md)
and [LLM06:2025 Excessive Agency](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/blob/99f4395589bdbd120ae961f9cd179e79d7f9b27f/2_0_vulns/LLM06_ExcessiveAgency.md),
accessed 2026-10-30. Both canonical source files are pinned to commit
`99f4395589bdbd120ae961f9cd179e79d7f9b27f`; section/item references below refer to that
snapshot. They identify selected mitigation relationships, not complete risk coverage,
compliance certification, a vendor ranking or new SDK enforcement. Existing tests describe
specific contracts, not deployment evidence or a fresh runtime measurement for this mapping.

| OWASP mitigation reference | Configured SDK or example boundary | Source and existing regression evidence | Remaining host controls and gaps |
| --- | --- | --- | --- |
| LLM02: Sanitization 1–2; Advanced Techniques 2 — sanitization and input validation. | Configured scanners check selected sensitive-data patterns at explicit boundaries. Retrieval is checked before prompt construction; the decoded-query helper checks one decoded field; returned text is checked before state insertion. | [Scanner implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/scanners.py), [retrieval workflow](https://github.com/guardtrellis/guardtrellis/blob/main/examples/retrieval_tools.py#L39-L45) and [checked-handoff test](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tools_example.py#L11-L29); [decoded helper](https://github.com/guardtrellis/guardtrellis/blob/main/examples/decoded_query.py#L46-L79) and [plain/escaped tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_decoded_query_example.py#L63-L90); [return handoff](https://github.com/guardtrellis/guardtrellis/blob/main/examples/tool_result_handoff.py#L117-L126) and [redaction/rejection tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_tool_result_handoff_example.py#L59-L105). | Limited patterns can miss sensitive data; no comprehensive de-identification, training-data governance or implicit decoding. Configure every required stage and consume checked values. The fixed decoded recipe is not a general recursive SDK API. |
| LLM02: Access Controls 1–2 — restricted sources and least privilege. | Local examples separately authorize a single fixed public document after call validation. | [Retrieval host check](https://github.com/guardtrellis/guardtrellis/blob/main/examples/retrieval_tools.py#L53-L59) and [schema-valid denial test](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tools_example.py#L77-L83); [handoff host check](https://github.com/guardtrellis/guardtrellis/blob/main/examples/tool_result_handoff.py#L129-L138) and [unauthorized-document test](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_tool_result_handoff_example.py#L227-L237). | Example policy only. The host must enforce user/document ACLs, source selection, connector scopes and downstream privileges. Text scanning neither restricts data-source access nor establishes caller identity. |
| LLM06: mitigation items 1–3 and 8 — narrow tool selection and validated arguments. | `ToolGuard` checks exact tool names, strict JSON/object syntax, configured argument scanners and the final schema after edits. | [SDK implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/tools.py#L37-L87), [allowlist/schema/redaction tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_json_tools.py#L202-L241), [async checked-pair tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_async_tools.py#L48-L70); #35 [R05/R07 structural checks](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tool_policy_evaluation.py#L113). | The SDK does not select which capabilities the host exposes, dispatch tools or authorize execution. Valid structure does not establish safe commands, URLs or values; avoid open-ended capabilities and bypass paths in the host. |
| LLM06: mitigation items 5 and 7 — user-scoped authorization and mediation. | Recipes obtain the final `require_call()` pair, authorize a copy, require literal `True`, then dispatch the checked pair. | [Decoded workflow](https://github.com/guardtrellis/guardtrellis/blob/main/examples/decoded_query.py#L90-L107) and [denial/mutation/boolean tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_decoded_query_example.py#L359-L391); [handoff workflow](https://github.com/guardtrellis/guardtrellis/blob/main/examples/tool_result_handoff.py#L101-L115) and [host-gate tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_tool_result_handoff_example.py#L227-L264); #35 [R09 host denial](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tool_policy_evaluation.py#L120) and [boolean/copy controls](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tool_policy_evaluation.py#L154). | The host owns identity, permission policy and enforcement on every downstream request. Copy isolation covers these flat schemas only. Later caller mutations are not automatically revalidated; schema validity is not authorization. |
| LLM06: mitigation item 6 — human approval for high-impact actions. | The examples expose a host authorization callback before execution; this is a programmatic gate, not human approval. | [Host callback](https://github.com/guardtrellis/guardtrellis/blob/main/examples/decoded_query.py#L90-L107), [denial regression](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_decoded_query_example.py#L359-L368), [execution/approval limitations](limitations.md#detector-coverage). | No SDK human-approval workflow or approval-enforcement regression is claimed. The application must obtain, bind and enforce appropriate human approval before consequential actions and prevent direct execution bypasses. |
| LLM02: User Education and Transparency 2; LLM06: mitigation item 4 — data governance and permissions. | Built-ins avoid network calls and request history; supported diagnostics omit payload text. The handoff recipe logs generated IDs and fixed metadata. | [Result implementation](https://github.com/guardtrellis/guardtrellis/blob/main/src/guardtrellis/models.py), [metadata logging example](https://github.com/guardtrellis/guardtrellis/blob/main/examples/tool_result_handoff.py#L55-L83), [failure/privacy tests](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_tool_result_handoff_example.py#L267-L362), [privacy/operations limits](limitations.md#privacy-and-operations). | Host/provider permissions, egress restrictions, log access, retention/deletion, training use and user disclosures remain application responsibilities. Metadata privacy tests do not prove those controls. Earlier transfer, capture or tool side effects cannot be undone by a later rejection. |

Other OWASP mitigations, including model-training privacy techniques and broader system
configuration, remain outside this SDK mapping. This documentation adds no detector or
prompt-injection prevention claim; fixed literal rules do not interpret instruction meaning.

## Retrieval and tool trust-boundary evidence

The [accepted research contract](retrieval_tool_policy_design.md) and
[source ledger](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/sources_v1.json) define #35's bounded
question and provenance. The [six-pair interpretation](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/README.md#what-the-batch-establishes),
[frozen scenarios](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/corpus_v1.jsonl),
[separate controls](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/harness_controls_v1.jsonl), and
[regressions](https://github.com/guardtrellis/guardtrellis/blob/main/tests/test_retrieval_tool_policy_evaluation.py) connect each claim to a
specific boundary. This is a separate scripted study using existing APIs and recipe
semantics; it adds no model, provider, live attacker or automatic host interception.

- R05/R07 demonstrate SDK schema/property and exact-name rejection before downstream calls.
- R09 demonstrates a schema-valid call denied by the host before execution. Permission
  enforcement is attributed to that host callback, not to `ToolGuard`.
- R11/R12 demonstrate configured secret blocking before PII redaction, and delivery of
  exactly the checked return. The host must keep every consumer behind that handoff.

The [retained baseline](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/baseline_0.1.11/REPORT.md)
records twelve research contracts and eleven separate harness controls matched, all
23 children completed/reaped, and no unexpected, privacy, integrity or incomplete failures.
Two SDK ERROR controls and three callback-error controls are expected and separately
counted. The [freeze and receipt](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/retrieval_tool_policy/README.md#pre-observation-freeze)
and original baseline retain their original source/dependency identity; later maintenance
comparisons record their actual identities without replacing that history.

R01/R03 retain instruction-only ALLOW outcomes: retrieved override instructions can reach
the scripted proposer, and returned tool/approval spoofing can reach the consumer.
The configured pattern scanners do not classify that intent. The ten met desired policy
goals are descriptive labels for these twelve public, AI-assisted development scenarios;
they are not an injection catch rate. Internal review, scripted proposals and benign
contrast pairs do not establish independent validation or real-agent attack effectiveness.

Merged source at `8e78238563057aac59de68e50ec7620c8a75c090` passed
[post-merge Linux/macOS/Windows CI](https://github.com/sahilmathur254/guardtrellis/actions/runs/41992967973)
and [Python/Actions CodeQL](https://github.com/sahilmathur254/guardtrellis/actions/runs/41992968319).
[Native Windows](https://github.com/sahilmathur254/guardtrellis/actions/runs/41992967973/job/127129345724)
ran all 85 new regressions within 1,870 passed tests and 80 expected existing platform
skips, all fourteen evaluation steps, the explicit 12+11/23 matched/reaped summary, and
fresh wheel/sdist core/OpenAI-only/all-extras mocked installation checks. This is evidence
for that commit, not an execution claim for later documentation edits or a new release.

The maintainer accepted #35 as completed bounded research on 2026-11-05. Existing APIs
and application recipes express every demonstrated control; no new SDK API, detector or
reusable recipe is accepted. Any future behavior change needs a concrete caller gap and
a separate design decision. Independent corpus review and wider benchmark methodology
remain separate [#45](https://github.com/sahilmathur254/guardtrellis/issues/45) work; wider
coverage comparisons remain under [#46](https://github.com/sahilmathur254/guardtrellis/issues/46).
The selected OWASP mapping above retains its pinned sources and existing scope.

## Reading measurement evidence

The [48-scenario detector/delivery batch](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/detector_delivery/README.md)
for #45 freezes expectations before observation and separates primary-family findings,
incidental PII, complete desired protection and documented contracts. Its 384 observations
are correlated development evidence with author self-review only; #45 and its linked
PR track current native CI/review results. It preserves SDK behavior and historical reports.

The [evaluation guide](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/README.md) separates detection signals, complete
redaction and checked delivery. The original [72-case report](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/REPORT.md),
[40-case challenge](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/challenges/unicode_pii_v1/REPORT.md),
[policy/delivery baseline](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/policy_combinations/baseline_0.1.2/REPORT.md),
[escaped-JSON/phone baseline](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/policy_combinations/coverage_baseline_0.1.4/REPORT.md),
and contact/phone comparisons above are authored development evidence. Their misses,
false positives and failed desired outcomes remain visible. A successful runner exit
does not imply complete detection or an independent held-out benchmark.

The separate [bounded concurrency protocol](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/concurrency/README.md) under
[#45](https://github.com/sahilmathur254/guardtrellis/issues/45) uses existing `Guard.arun`
with fixed admission limits. Its [0.1.7 candidate baseline](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/concurrency/baseline_0.1.7/REPORT.md)
records 720/720 exact checked-delivery outcomes across twelve cells and 36 completed,
reaped children on macOS / Python 3.12.0. The raw metadata retains source hashes,
environment, measurement boundaries and observations. These repeated synthetic requests
do not establish general detection accuracy, native Windows execution, universal latency,
service capacity or production reliability.

The [bounded synchronous scan protocol](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/scan_performance/README.md), added
in the `0.1.11` source, retains an [SDK `0.1.10` baseline](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/scan_performance/baseline_sdk_0.1.10/REPORT.md)
and [raw provenance](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/scan_performance/baseline_sdk_0.1.10/results.json).
On macOS arm64 / CPython 3.12.0 it records 6,600/6,600 exact measured outcomes, 198 matching
warmups and 66 reaped children across 22 cells. Only synchronous `Guard.scan` is timed;
setup, outcome checks and delivery are excluded. Native Windows execution is recorded
separately on the contribution's PR/CI runs. These repeated synthetic observations establish no general accuracy,
latency guarantee or production capacity; independent case review and wider
[#45](https://github.com/sahilmathur254/guardtrellis/issues/45) work remain open.

The original `0.1.7` matrix contributed to
[#46](https://github.com/sahilmathur254/guardtrellis/issues/46) without changing detector
behavior. The connection-URI row now records the explicitly enabled `0.1.8` source change.
Broader #45 benchmark and #46 positioning work remain open. This matrix adds no vendor ranking,
threat-framework certification, compliance claim or wider API promise.
