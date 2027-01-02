# Changelog

See [PyPI](https://pypi.org/project/guardtrellis/) for package availability and
[GitHub releases](https://github.com/guardtrellis/guardtrellis/releases) for published
artifacts and verification evidence.

## 0.3.0rc1

Release candidate of 0.3.0, Python package only. `pip install guardtrellis` keeps installing the
latest stable release; ask for this one with `guardtrellis==0.3.0rc1`. The standalone binaries,
editor extension and agent plugins described below are not published yet.

GuardTrellis becomes a local guard for AI agents as well as an SDK. The SDK stays the single
source of detection and policy; agent hosts and editors reach it through one command.

- **Agent hooks.** `guardtrellis hook <host> --protocol 1` answers Claude Code, Codex,
  Copilot and Cursor hook events in each host's own format, from `decision-table.json`:
  policies `agent-default`, `secrets`, `privacy` (which also blocks personal data in prompts) and `audit` (audit never blocks). Prompts,
  file reads, tool arguments and tool output are checked where the host allows it; what a
  host cannot do is a documented gap (`docs/spec/decision-table.md`). Every failure to scan
  (an event over 16 MiB, invalid JSON, nesting past 200 levels, an unknown or malformed
  event, the deadline, an internal error) is a `scan_error` with its own code and fails
  closed under every policy but `audit`.
- **Sensitive files, however they are read.** A shell command that would print a secret store
  (`cat .env`, `grep KEY .env`, `base64 < id_rsa`), a search inside one and Copilot's file
  viewer are denied like a direct read. On Claude Code, so is a prompt naming with `@` a
  secret store or a file that holds a secret. `ls`, `source .env`, `--env-file .env` and
  `cp .env.example .env` still run. What a script opens by itself, and variables printed after
  the file is loaded, are a documented gap.
  Source code such as `app.env.ts`, `.env.d.ts` and public bundles such as `fullchain.pem`
  are no longer taken for secret stores.
- **Copilot prompts.** Copilot cannot refuse a prompt, so one holding a secret is replaced
  before the model gets it: the model reads a notice instead, in that turn and when the
  session is resumed (`userPromptTransformed`). Copilot keeps what was typed in its own local
  session files. Before Copilot CLI 1.0.115 a message sent while the agent works is not
  checked; `doctor` warns.
- **A broken hook on Copilot.** Copilot lets everything through when a hook hangs, and prompts
  and tool output when it crashes or is missing. The commands install writes now answer for
  the hook: the prompt is replaced with a notice, the tool call denied and the output
  withheld. So after removing the binary, uninstall the hooks too (`guardtrellis uninstall
  copilot`). `guardtrellis upgrade copilot` adds this to hooks installed earlier, and `doctor`
  says when it is missing. Hooks installed with `--policy audit` stay as they were. If the
  shell itself is stopped, or the machine stalls for 30 seconds, Copilot still lets the event
  through.
- **Withheld results on Claude Code.** Claude Code shows a tool's original output when the
  replacement has the wrong format. Every built-in tool of 2.1.335 now gets one it accepts,
  so a result GuardTrellis could not check or mask stays away from the model for subagents,
  notebooks, images and web searches too.
- **Install and health.** `guardtrellis install|uninstall|upgrade|doctor|version`: hook
  entries are written in canonical form from install's own arguments (`--policy` recorded
  in a receipt), never copied from existing entries; `doctor` checks binary, protocol,
  attestation, host versions, duplicates, edits since install and the installed policy.
  Self-protection of hook entries and the binary is best effort and precision first,
  including git commands that would discard a host config's uncommitted change, hard links
  (`cp --l`), extraction into a host-config folder (`7z -o`, `unrar`, `cpio -D`), words
  split by line continuations, an inline script's arguments (`sh -c 'rm "$1"' _ FILE`) and
  the names xargs reads (`-a FILE`, `< FILE`, a pipe). A tool call whose commands take over
  5 s of CPU to read is denied (`self_protection_budget_exceeded`). A here-doc's text is data
  (`cat > f.py <<'EOF'`) unless a shell reads it or the same call runs the file it writes.
- **Detection.** A new default detector pack with a detector catalogue, encoded and
  disguised forms (invisible characters, keys split or glued by them, common encodings),
  connection strings and Stripe keys; one engine with bounded chunking up to 1,000,000
  characters. Past 256 findings a redaction masks each window that went over the cap whole,
  or withholds the output; invisible characters are still removed exactly. A key block whose
  closing line is disguised ends at that line, so the text after it survives, also across a
  window boundary; when its closing line also appears inside the body, the mask runs to the
  last one before the next key, never ending early. Partial coverage of encoded text is reported even past the cap
  (`coverage_partial_encoded`). Keys in structured tool output are scanned and masked like
  values.
  On by default now, each only where the value looks generated or its word is nearby: Stripe
  live keys, connection URIs with a generated password, AWS secret keys (including the
  `SecretAccessKey` field of AWS CLI and SDK JSON) and Datadog keys after their keyword,
  environment-style secrets (`API_TOKEN=`), `Authorization: Bearer` tokens, and, with their
  word, Aadhaar, PAN and Indian mobile numbers. Every detector pattern is tested to run in
  linear time. Known misses: `evaluation/readiness_v2/known_misses.md`.
- **Config and audit.** User, project and managed config files with managed > user >
  project precedence; a project can only tighten. A local audit log in JSON lines with
  codes and counts only, never matched text.
- **Editor protocol.** `guardtrellis check --protocol 1` speaks the versioned editor
  protocol (`docs/spec/protocol-v1.schema.json`) and decides with the same engine and
  policies as the hooks, within the v1 limits (100,000 characters, 400,000 bytes; above them
  `text_limit_exceeded`): a draft (stage `input`) is judged like tool output and comes back
  masked; other text is judged as file content. A draft comes back only from a complete check:
  beside any incomplete-check code (the cap, partial coverage, a size or work limit, a scan
  error) the answer carries no text, and the schema and both readers refuse one. Past 256
  findings the answer is `error` with only `finding_limit_exceeded`.
- **Bundled binaries.** `guardtrellis self-install --sha256 HEX` places a verified bundled
  binary at the stable path (one atomic switch, under a lock, never over a GuardTrellis
  installed another way); each build carries a manifest of every file's SHA-256, checked by
  `self-install` and `doctor`. `install copilot --scope project --portable` writes hook
  commands with no user name or local path; they fail closed when the binary is missing.
- **Delivery.** Standalone binaries for Linux, macOS and Windows with install scripts
  (`install/`), SHA256SUMS and attestation checks, an install receipt and a stable path.

- **Agent-host arms.** `arms/claude-code` (a plugin and a marketplace), `arms/codex`,
  `arms/copilot` (hook templates and cloud-agent setup steps) and `arms/cursor` (from the
  guardtrellis-cursor companion), every hook entry generated from `install`. Codex entries
  set `onFailure: "block"` (Codex 0.173 or later). `doctor` counts a host plugin as a route
  only when it really runs, and self-protection covers the GuardTrellis plugin and its
  folders. The audit record is written before the hook's answer (at most 50 ms of lock wait).

- **Release checks.** `scripts/release/dry_run.py` builds every artifact from `VERSION` and
  checks each with the store's own tools offline (a `--release` run uses only CI's prebuilt
  binaries, checks Linux against glibc 2.17, and refuses stand-ins); `docs/security-model.md`
  states what is and is not protected, drift-tested against the spec; `SECURITY.md` and
  `SUPPORT.md`.
- **Quickstarts.** `docs/quickstart/` has one page each for Claude Code, Codex, Copilot,
  Cursor and VS Code; the agent pages are run as written against the real host CLIs.
- **Fail closed on a broken install.** A configuration subsystem that cannot load is an error,
  not "no settings": the hook gives its fail-closed answer, the editor protocol answers
  `runtime_error`, and `doctor` reports it. The hook's deadline is armed before configuration
  loads, so startup counts against it.
- **LangGraph extra removed.** `guardtrellis[langgraph]` is not offered in 0.3.0, because LangGraph
  always installs `orjson`, which has open advisories and no patched release. The example stays,
  and the [migration guide](docs/migrating-0.2-to-0.3.md#langgraph) covers installing it yourself.
- **Known limits** are one table in `docs/security-model.md` (commands assembled at run time,
  Copilot prompts, slow and background commands in Copilot and Codex, Cursor shell output, weak findings that only warn, the encoded-text
  budget, `audit`, look-alike scripts, the config pre-check); each quickstart links to its
  rows.
- **Release path.** `release.yml`, which publishes the SDK to PyPI through trusted
  publishing, is back in the root `.github/workflows/` and builds `sdk/`; binaries, the VSIX
  and agent plugins will be signed by `release-platform.yml`, which install scripts and
  `doctor` now name.
- **Windows.**
  - **Git index reading.** Self-protection reads the git index on Windows. Before this, every
    index read as unknown there.
  - **Commands that were let through.** These git commands over a host config are now denied:
    pathspec commands (`checkout --`, `restore --staged`, `reset --`, `checkout-index`,
    `update-index`) and `diff | apply`. So is `find -path … -delete`.
  - **`~`** expands from `HOME`, as Git Bash and git expand it.
  - **Finding the binary on Python 3.11.** Hooks and attestation find a console script whose
    `argv[0]` lacks `.exe`.
  - **No crash on unexpected text.**
    - Output from `gh`, `cosign` and the host's version command is read as UTF-8.
    - The CLI escapes what the console cannot print.
    - An install receipt can be named for a home folder whose name is not valid UTF-8.
  - **Paths.** The audit log and the delivery prefix treat an `XDG_*` value that starts
    with `/` as absolute.
  - **The fingerprint salt** is never created through a linked or junctioned parent.
  - **`doctor`** reads hook commands with Windows quoting rules.

Upgrade note: every 0.2.1 name imports and resolves as before, and `guardtrellis check`
without `--protocol` keeps 0.2.1's detectors and decisions; `--profile default` opts in to
the expanded pack, and `--stripe-keys` works as in the 0.2.x CLI. Any `check` whose scan was
incomplete exits 3 with no checked text. In Python, the default detector pack finds more
than 0.2.1 did; select the `legacy-0.2` detector profile to reproduce 0.2.1's detection, and
note that a warning still delivers the text. See the
[migration guide](docs/migrating-0.2-to-0.3.md). The
console script now enters `guardtrellis.cli:run`, which adds the subcommands above. Python
3.11–3.14; runtime dependencies are unchanged.

## 0.2.1

- Add opt-in local detection for selected Stripe secret/restricted test/live account-key
  shapes through `SecretScanner(stripe_keys=True)`, with complete supported spans,
  checked blocking/redaction and bounded input/candidate/attempt work. Preserve disabled
  defaults and publishable-key handling. Retain the frozen 48-scenario baseline and
  versioned default/enabled comparisons, including expected errors, false positives,
  unsupported misses and partial protection.
- Add an application-owned, disabled-by-default metrics recipe for synchronous checked
  retrieval handoffs, with explicit optional source-checkout dependency profiles and
  exported-metadata privacy/fault regressions. No installed telemetry API, automatic
  interception, payload capture or tracing is added.
- Validate both existing OpenAI/Azure examples against isolated direct-minimum and locked
  dependency profiles, including no-network construction, request/delivery, cleanup and
  wheel/sdist installation regressions. Preserve their mocked-verification scope and
  existing dependency requirements. Refresh canonical package links for the organization
  repository and roadmap.

Upgrade note: existing scanner defaults, CLI policies, core dependencies and optional
dependency ranges are unchanged. Stripe detection is disabled unless explicitly selected;
applications should test their own supported formats and consume only checked values.
Detection covers the documented ASCII shapes, not credential validity, webhook or
organization keys, generic secrets or implicitly decoded JSON. Limit ERROR outcomes
withhold checked text and are not detections. The metrics helper remains a source recipe,
and provider profiles do not establish live-service behavior or compatibility across
every allowed dependency version. See the [Stripe guide](docs/stripe_keys.md),
[metrics guide](docs/observability.md) and [provider profiles](docs/openai.md#isolated-compatibility-profiles).

## 0.2.0

- Migrate the existing optional Gemini extra to Google Gen AI SDK 3 and HTTPX2,
  preserving the example's explicit Developer API endpoint/version, bounded request
  configuration and checked input/output delivery. Conflicting HTTP backend settings
  now fail before client construction without disclosing their values.
- Add constrained minimum-pair and locked Gemini-only checks, synchronous cleanup and
  no-network regressions, and independent wheel/sdist installation smokes. Preserve
  existing core/OpenAI/all-extras checks and frozen evaluation identities.
- Refresh locked optional/development dependencies from the post-0.1.12 maintenance
  batch, including LangGraph, LangSmith, OpenAI and Ruff.

Upgrade note: the Gemini extra now requires `google-genai>=3.0.0,<4` and
`httpx2>=2.12,<3`. Copied SDK 2 adapters must migrate HTTPX-specific objects and exceptions,
review OS certificate trust and follow the example's backend environment restriction;
see the [migration guide](docs/gemini.md#sdk-3-migration-for-020). Core APIs, scanner behavior,
defaults, supported Python versions and other extras' declared requirements are unchanged.
The historical SDK 2 live smoke does not validate SDK 3; this migration is mock-verified.
Until publication, current 0.1.x maintenance continues. After 0.2.0 publication, maintenance
targets `main` and the latest release; no parallel 0.1.x backport line or support lifetime
is promised. Applications retaining SDK 2 can pin `guardtrellis[gemini]<0.2` and their own
provider dependencies. See the [support position](docs/compatibility.md#gemini-sdk-3-transition).

## 0.1.12

- Add a frozen, offline retrieval/tool trust-boundary study with twelve research
  scenarios, eleven separate harness controls, 85 regressions and native CI replay.
  Record exact checked outcomes, bounded child cleanup and metadata-only reports,
  retaining the two instruction-only ALLOW limitations and original SDK 0.1.11 baseline.
- Connect the accepted study to existing control-coverage mappings, distinguishing
  SDK structural/pattern checks from application-owned authorization and checked delivery.
  This closes the bounded research without adding an SDK API, detector or recipe.
- Refresh locked optional/development dependencies, including the pyasn1 0.6.5 security
  update in the optional Gemini dependency chain. Fix test isolation for the updated
  pytest stack and restore native macOS CI on the macOS 26 ARM64 image.

Upgrade note: public SDK APIs, scanner behavior/defaults and declared dependency ranges
are unchanged. Applications using Gemini should refresh their own dependency locks and
adopt the reviewed pyasn1 0.6.5 update; the package does not enforce a new transitive
minimum. Scripted research contracts do not establish injection detection accuracy or
model attack resistance. Host authorization and consuming only checked values remain
application responsibilities; see the [coverage interpretation](docs/coverage.md#retrieval-and-tool-trust-boundary-evidence).

## 0.1.11

- Add a frozen, bounded synchronous scan measurement batch with 18 comparable
  default/opt-in policy, size and action cells plus four separate connection-URI
  controls. Retain exact checked-delivery outcomes, individual timings, incomplete
  work and privacy/cleanup evidence, with native CI reproduction and no timing gate.
- Add six partial control mappings to revision-pinned OWASP LLM02:2025 and LLM06:2025
  guidance, linking configured SDK/example behavior to source, tests, exclusions and
  application-owned authorization, approval, permissions and data governance.

Upgrade note: SDK APIs, scanner behavior/defaults and dependency requirements are
unchanged. The retained scan baseline describes SDK 0.1.10 on macOS, and repeated
synthetic measurements do not establish general accuracy, tail latency or production
capacity. The selected OWASP mapping is not certification or complete risk coverage.

## 0.1.10

- Bound JSON Schema validation to 10,000 keyword dispatches and validator evolutions
  per scan, including local-reference and annotation traversal. Exhaustion returns
  ERROR with `json_schema_work_limit`, withholding checked text and tool arguments.
- Retrieve exceptions from discarded Guard-owned async work during cancellation and
  from late returned Futures/Tasks after timeout. Drain completed Futures directly,
  including those owned by a closed loop, without leaking payloads through cleanup errors.
- Isolate release installation smokes from authoritative package artifacts. Pin
  publication and retention to producer artifact IDs, require actual successful TestPyPI
  jobs, and preserve verification-only retry handling before unchanged-artifact promotion.
- Lock the release build backend and its dependency closure, require hash-verified
  tooling wheels, and build offline without isolation before sealing the candidate.
  Source-install smokes seed the reviewed backend explicitly. Runtime dependency
  requirements and ordinary consumer build requirements are unchanged.

Upgrade note: valid JSON can now exceed the schema-work budget. For example,
`{"items": {"type": "integer"}}` accepts 4,999 integer elements but returns
`json_schema_work_limit` at 5,000. Revalidate representative large arrays, reference
graphs and annotation-heavy schemas, and handle ERROR without consuming unchecked data.
The budget limits traversal work, not individual-keyword CPU time or a whole-command
deadline. Cancellation still cannot forcibly stop worker threads or arbitrary background
work. See the [API limits](docs/api.md) and [release guide](docs/releasing.md) for the
remaining application responsibilities and the producer-ID requirement for promotion.

## 0.1.9

- Add core `guardtrellis check` and `python -m guardtrellis check` commands for one
  explicitly selected local UTF-8 file or stdin stream, with fixed secrets/privacy
  policies and explicit stage selection. Existing detector defaults are unchanged.
- Add bounded, metadata-only text/JSON reports and opt-in checked-text output to a
  pipe/file, with strict configuration validation, ordered writes and handled I/O errors.
- Add a separately versioned 48-scenario detector/delivery evaluation with expectations
  frozen before observation, primary-family scoring, retained format/context misses,
  bounded child processes and cross-platform reproduction. SDK behavior is unchanged.

Upgrade note: existing SDK APIs and detector defaults are unchanged.
Connection-URI and formatted-phone checking still require explicit options. REDACT exits
zero with transformed text; strict PII CI must inspect findings. Discard checked stdout on
nonzero exit and never redirect either output stream to the input file. See the
[CLI guide](docs/cli.md) for bounds, exit codes and host-owned deadline requirements.

## 0.1.8

- Add explicitly enabled `SecretScanner(connection_strings=True)` for password-bearing
  PostgreSQL and MongoDB URIs, including PostgreSQL query passwords. The option requires
  BLOCK, reports whole candidate spans, and preserves overlapping token signatures.
- Bound opted-in input size, candidate length and candidate attempts, including direct
  scanner calls. Processing failures and changed block-only configuration return static
  ERROR results without checked output.
- Add default-versus-opt-in comparisons against the frozen connection-string corpora,
  separate supported-format acceptance, all-stage delivery regressions and bounded resource
  probes. Preserve raw escaped-JSON misses and historical evidence.
- Refresh locked optional/development dependencies, including certifi and OpenTelemetry,
  and pinned CI/publishing actions. Declared dependency ranges remain unchanged.

Upgrade note: existing `SecretScanner()` calls and dependency requirements are unchanged.
Enable the option explicitly before redactors in each required stage. Nonempty masks and
placeholders can block; malformed or unsupported formats can remain undetected. JSON
decoding stays application-owned. See the [connection-URI guide](docs/connection_strings.md)
for supported boundaries, processing limits and exclusions.

## 0.1.7

- Preserve the Gemini example's one-request contract with newer Google Gen AI SDKs by
  disabling automatic continuation. Incomplete responses with continuation tokens become
  `ERROR` without another HTTP request or deliverable text. Retain compatibility with older
  supported SDKs that do not expose the continuation option, with mocked regressions at the
  actual HTTP boundary.
- Refresh the locked optional integrations and development tooling: FastAPI, LangGraph,
  LangGraph Checkpoint, LangSmith, OpenAI, Google Gen AI, and Ruff. Declared dependency
  ranges remain unchanged.
- Add a separate bounded concurrency evaluation for existing async APIs, with exact
  checked callback delivery, rejection isolation, resource observations and a reduced
  cross-platform CI protocol. Retain historical evidence and incomplete measurements;
  no detector, scheduler or SDK deadline change is included.
- Add a control-coverage guide linking configured behavior to source, regression tests,
  retained evidence and application responsibilities. Refresh current roadmap and recipe
  status while preserving historical reports and decisions.

Upgrade note: applications that copied `examples/gemini_app.py` should adopt its explicit
continuation configuration when updating the Gemini SDK. No core SDK API, default-policy,
or detector behavior changes from `0.1.6`.

## 0.1.6

- Add optional `PIIScanner(phone_mode="formatted")` for a bounded ASCII international
  phone grammar: an explicit plus, 8–15 digits, single spaces/hyphens between groups,
  and at most one balanced parenthesized digit group. Match and redact complete original
  spans, including `+12025550123-4567`; invalid/overlong candidates do not fall back to
  a contiguous-prefix match. Such candidates remain undetected, rather than being blocked.
- Add regression coverage and a versioned default-versus-formatted evaluation with exact
  action, span and checked-delivery comparisons, retained limitations, and bounded resource
  observations. Preserve all historical corpora, profiles and baseline reports.
- Simplify the distribution smoke stages while preserving core-only, OpenAI-only and
  all-extras installations, assertions and example executions for both distributions.

Upgrade note: existing calls retain the default `phone_mode="contiguous"`, including its
known partial-prefix matches. Enable formatted mode explicitly in each desired stage;
`formats` still controls whether phones are checked. This additive optional API retains
the `0.1.x` compatibility contract. Malformed candidates can lose legacy prefix findings
when opting in. Phone-like signed numbers remain ambiguous; national numbers, extensions,
Unicode separators/digits, dotted formats and verbal obfuscation remain unsupported.
There is no implicit JSON decoding, dependency change, or change to the fixed contact recipe.

## 0.1.5

- Add an application-owned decoded contact recipe for a fixed two-field schema using
  existing public APIs. Check both decoded fields for secrets before PII redaction,
  enforce whole-call limits, retain separate decoded provenance, and authorize only the
  final schema-validated checked arguments. Include regression and fresh-install smokes.
- Add a separate authored contact comparison and the retained 63-case escaped-JSON/phone
  development baseline. Keep raw-text misses, formatted-phone limitations and exact-delivery
  mismatches visible; these evaluations do not establish general detection accuracy.
- Fix Windows temporary-directory cleanup in the resource evaluation worker and simplify
  distribution smoke setup. Add a PyPI download badge outside the generated release block.

No core runtime API, dependency-requirement, default-policy, or detection-rule changes from
`0.1.4`. Applications must explicitly adopt the contact recipe; upgrading alone does not
enable decoded-value inspection. Formatted-phone coverage remains a separate follow-up.

## 0.1.4

- Add a core-only tool-result handoff recipe using the existing public API. Validate and
  authorize the tool call, then check returned text before the next model or agent-state
  consumer receives it. Include redaction, rejection, callback/scanner failure, privacy,
  original-return reuse, and fresh distribution installation coverage.

No core runtime API, dependency-requirement, or detection-rule changes from `0.1.3`.

## 0.1.3

- Add a core-only decoded `search.query` recipe that checks equivalent plain/escaped
  supported values using current public APIs, revalidates edited JSON, and dispatches
  only final checked arguments after application authorization. Include bounded-input,
  Unicode, scanner-failure, privacy, and no-dispatch tests and fresh distribution smokes.
- Record the accepted recipe-first decoded-JSON decision. A shared nested/multi-field
  checker remains deferred until a concrete caller need justifies a separate core API.

No core runtime API, dependency, or detection-rule changes from `0.1.2`.

## 0.1.2

- Document and regression-test async tool handoff after redaction, rejection, scanner
  failure, timeout, and caller cancellation, including late scanner completion.
  Clarify per-scanner deadlines and caller-owned authorization/execution limits.
- Add a core-only policy/operations recipe showing separate input, retrieval, tool, and
  output policies, checked-data handoff, metadata-only logging, and application resource
  controls. Include rejection/failure tests and distribution smoke coverage.
- Add a separate versioned synthetic evaluation for scanner combinations, secret signatures,
  JSON/tool validation, and checked callback/tool delivery. Report detection and delivery
  mismatches separately while retaining known misses, false positives, and historical corpora.
- Expand the roadmap and propose a decoded-JSON values contract for maintainer review.
  The proposal does not implement or change structured-value scanning.

No core runtime API, dependency, or detection-rule changes from `0.1.1`.

## 0.1.1

- Add the GuardTrellis logo to the repository README and packaged PyPI description.
  Include the original image in the source archive.
- Make callback-timeout regression tests deterministic across platforms, covering both
  callbacks that start before cancellation and coroutine cleanup when startup is delayed.

No runtime API, dependency, or detection-rule changes from `0.1.0`.

## 0.1.0

- Adopt a [compatibility and support policy](docs/compatibility.md) for the `0.1.x`
  final-release series: preserve documented public imports, call signatures, result fields,
  action/stage meanings, and existing diagnostics; define detection-fix exceptions,
  deprecation notices, supported Python versions, and dependency/maintenance expectations.
- Prepare non-alpha package metadata and matching installation instructions. Update current
  documentation to describe the compatibility promise while retaining historical alpha notes,
  evaluation reports, and provider verification limits.
- Define changelog maintenance rules for user-visible changes, compatibility/dependency
  changes, detection fixes, and migration guidance. Distinguish normal GitHub releases from
  prereleases in the publishing checklist.

No core runtime or scanner-rule changes from `0.1.0a4`. Applications using its documented
API need only update their version pin and run their application checks. Copied OpenAI/Azure
SDK 2 adapters from earlier alphas still need the
[SDK 3 migration](docs/openai.md#sdk-3-compatibility) already included in `0.1.0a4`.
Detection coverage, serialized-JSON scanning, async cancellation, and host-owned authorization
retain their [documented limitations](docs/limitations.md).

## 0.1.0a4 — 2026-09-28

- Add a runnable retrieval/tool-call recipe using only core dependencies. It demonstrates
  checking retrieved text before prompt assembly, validating proposed tool arguments, and
  executing the checked call behind application-owned authorization. Rejection tests and
  fresh distribution smokes cover the complete recipe.
- Add a separate 40-case synthetic Unicode/PII development challenge set with provenance,
  multilingual context, benign cases, escaped JSON pairs, and retained failures. Reports
  include per-family/language results and action counts; the original 72-case corpus and
  historical reports are preserved. These development results are not an independent benchmark.
- Migrate the optional OpenAI/Azure examples to OpenAI SDK 3 and HTTPX2. The `openai` extra
  now requires `openai>=3,<4` and `httpx2>=2.12,<3`. Custom transports, clients, and exception
  handling must use HTTPX2; its default certificate trust comes from the operating system.
  See the [migration guide](docs/openai.md#sdk-3-compatibility). Both provider paths remain
  mock-verified; no new live provider verification is claimed.
- Refresh the package description, versioned installation commands, guide links for PyPI,
  and roadmap completion evidence.

No core Guard/scanner API or detection-rule changes. This remains an experimental alpha;
application authorization, execution limits, and output handling remain the host's responsibility.

## 0.1.0a3

- Generate the module version and README installation instructions from `pyproject.toml`.
  CI checks source, lockfile, and changelog agreement; release validation checks the README
  embedded in both distributions and the description returned by TestPyPI and PyPI.
  Corrects the stale `0.1.0a1` installation pin shipped in the `0.1.0a2` description.

- Reproducible offline resource measurements in bounded child processes, with retained
  CPU/wall stops, input/finding/depth boundary cases, expensive schemas, and cancellation
  observations. Includes host-control guidance and a separate reviewed local baseline;
  no core runtime limits or detection rules change.

## 0.1.0a2 — 2026-09-26

- Optional OpenAI Responses callback example with a credential-free HTTP mock, tested
  input/output boundaries, and a separately opted-in one-request live smoke. Adds the
  `openai` extra without changing core dependencies or public Guard APIs. Live verification
  is pending; see the [integration guide](docs/openai.md).
- Standalone Azure OpenAI Chat Completions example using the same optional SDK extra,
  with mocked HTTP boundary/failure tests and a separate, explicitly opted-in bounded
  live command. Azure live verification is also pending; see its [guide](docs/azure_openai.md).
- CI installation coverage for macOS and Windows alongside Linux Python 3.11–3.14.
- Optional Gemini Developer API example with a separate `gemini` extra, mocked boundary
  tests, and a one-request live smoke for an approved Free Tier project. See the
  [Gemini guide](docs/gemini.md#recorded-live-smoke-2026-09-26) for the passing one-request
  live smoke on 2026-09-26 (10 input and 5 output tokens).
- Clarified which synthetic evaluation fixtures and baselines belong in version control.

No core Guard/scanner API or detection-rule changes. The recorded `0.1.0a1` synthetic
baseline is retained. Gemini supplies the recorded live provider evidence; OpenAI and
Azure remain mock-verified only. Published after the
[TestPyPI rehearsal](https://github.com/sahilmathur254/guardtrellis/actions/runs/36245484256)
and [PyPI promotion](https://github.com/sahilmathur254/guardtrellis/actions/runs/36245714535).
Its package description contains an outdated installation pin; use the latest release instead.

## 0.1.0a1 — 2026-09-25

The first alpha is available on [PyPI](https://pypi.org/project/guardtrellis/0.1.0a1/).
The [GitHub prerelease](https://github.com/sahilmathur254/guardtrellis/releases/tag/v0.1.0a1)
records the exact source commit, unchanged rehearsed artifacts, and verification evidence.
Publication is tracked in [#4](https://github.com/sahilmathur254/guardtrellis/issues/4).

### Included

- Typed `Guard` and scanner contracts with synchronous/asynchronous entry points,
  explicit input/output/retrieval/tool stages, and ordered redaction provenance.
- Explicit allow, warn, redact, block, and error outcomes. Rejected inputs do not reach
  callbacks; blocked/error results do not expose ordinary deliverable text or arguments.
- Local checks for documented PII shapes, selected secret signatures, Unicode control/format
  characters, literal policies, strict JSON/constrained Draft 2020-12 schemas, and tool-call
  name/object-argument validation.
- Bounded text, findings, and JSON depth; per-operation async waits with documented
  cancellation limitations; metadata-only diagnostics and payload-free rejection errors.
- Optional, credential-free callable, FastAPI, and LangGraph examples. The core requires
  only jsonschema and referencing plus their dependencies, with no provider SDK or model download.
- Python 3.11–3.14 support, typed package metadata, Apache-2.0 licensing, wheel/sdist
  installation checks, and a reproducible synthetic smoke evaluation with retained failures.

### Compatibility and known limitations

This is an experimental API. Names, contracts, and dependencies can change before a stable
version; such changes will be documented with migration guidance. Pin an exact alpha version
or source commit when evaluating it. No new runtime API changes are included in release preparation.

Checks inspect only explicitly supplied text and configured formats. Coverage excludes many
PII/secret formats and semantic safety judgments. WARN permits delivery, unconfigured stages
permit bounded text, and tool validation supplies neither authorization nor sandboxing.
Outputs are checked only after the complete callback response; there is no streaming API.
Async timeout does not terminate arbitrary Python code or undo callback side effects.

The 72-case authored smoke corpus includes four known misses and two false positives. Its
aggregate results are not a general accuracy estimate or an independent security benchmark.
See [limitations](docs/limitations.md), [API contracts](docs/api.md), and the
[evaluation report](evaluation/REPORT.md) before integrating.
