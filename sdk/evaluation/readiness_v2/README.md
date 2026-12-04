# Readiness evaluation v2 (detection)

Measures the 0.3.0 default detectors for the platform's readiness gate and writes evidence
in the shape of `gates/evidence/detection.json` (the "detection" dimension of
`scripts/readiness_score.py`). Unlike the frozen evaluations next to it, this one tracks the
current default profile; it is not pinned to `legacy-0.2`.

```sh
cd sdk
uv run --frozen python evaluation/readiness_v2/run.py --out detection.json
uv run --frozen python evaluation/readiness_v2/run.py --no-real-files --out detection.json
uv run --frozen python evaluation/readiness_v2/run.py --pin   # after a uv.lock change
```

| Exit | Meaning | `--out` (evidence) |
| --- | --- | --- |
| 0 | Every expectation holds | Written |
| 1 | A listed format or disguise regressed, a known miss is now caught, the benign corpus produced a finding, a real-file blocking finding is untriaged, or a real-file non-blocking count is over its ceiling in `ceilings_v2.json`. A blocking rate over `--max-blocking-per-100k-lines` (default 1.0, as in `gates/thresholds.toml`) is recorded as `over_limit`, a measured outcome the score penalises, not a failed run | Not written; a stale file is removed |
| 2 | The real-file corpus does not match its manifest | Not written; a stale file is removed |
| 3 | `--no-real-files`: a partial run | Not written; a stale file is removed |

`--report` always gets the diagnostics, in a shape a gate cannot score. Evidence and
report hold codes, counts, case ids and file locations, never matched text.

## What is measured

Gated metrics (read by `scripts/readiness_score.py`) count the **default profile only**.
Opt-in coverage is reported next to them under its own keys.

| Metric | Gated | Corpus | Configuration |
| --- | --- | --- | --- |
| `secret_formats_caught_default` / `secret_formats_total` | yes | `corpus.secret_cases()`, 32 formats (10 of them from opt-in families, read by default in their precise form since the detection boost) | The default `SecretScanner()` |
| `secret_formats_caught_opt_in` / `secret_formats_opt_in_total` | no | The 10 opt-in formats | Each under its own option (`stripe_keys`, `connection_strings`, `extended_uris`, `credential_assignments`) |
| `disguises_caught_default` / `disguises_total` | yes | `evasion_cases()`, `pii_evasion_cases()` (expected caught) and `known_miss_cases()`, `pii_known_miss_cases()` (expected missed, listed in [known_misses.md](known_misses.md)) | The default `SecretScanner()` / `PIIScanner()`; caught means a covering finding of the right class and a redaction that removes the disguised value |
| `pii_cases_caught_default` / `pii_cases_total` | yes | `pii_cases()`, 11 cases (3 Indian formats, read by default next to their own word since the detection boost) | The default `PIIScanner()` |
| `pii_cases_caught_opt_in` / `pii_cases_opt_in_total` | no | Aadhaar, PAN, Indian mobile | `PIIScanner(formats=[format])` |
| `benign_false_positives` | yes | `benign_cases()`: hashes, lockfiles, images, certificates, code that names credentials, documented examples | Every secret family, every PII format, invisible characters; any finding counts |
| `real_file_blocking_per_100k_lines` | yes | The pinned real-file corpus below | Default detectors; every finding whose class agent-default blocks on a file read (`secret`, `over_cap`, `scan_error`), true positives included |
| `real_file_false_positive_per_100k_lines` | no | As above | Only findings triaged as false positives |
| `real_file_all_families_per_100k_lines` | no | As above | Every opt-in secret family and every PII format on |
| `real_file_non_blocking_per_100k_lines` | no, held under ceilings | As above | Default detectors; every finding agent-default does not block (`secret_weak`, `pii`, `invisible`, `coverage_partial`, `sensitive_path`: they warn or redact) |
| `real_file_all_families_non_blocking_per_100k_lines` | no, held under ceilings | As above | The same classes with every opt-in secret family and every PII format on |
| `real_file_controls_off_per_100k_lines` | no | As above | Default detectors with the false-positive controls off (documented examples, private-key markers, Twilio and card context; JWTs and Google keys counted as blocking) |
| `scan_ms_per_100k` | no | `corpus.cost_text()`, 100k characters that reach the normalised view | Every secret family, every PII format, invisible characters, through a plain `Guard`; best of 15, measured before the corpus scan (the 60 ms budget is WS1.4b's, #8). `details.scan_cost.ms_per_100k_with_shared_views` is the same scan inside `shared_views()` (equal since WS1.4b, as a `Guard` now shares one view per run itself); `view_to_raw` and `full_to_reference` are the ratios the SDK suite bounds (0.55 and 1.5), timed in turns |

Every credential-shaped value is generated at run time from a fixed seed; no file here
holds one, and invisible or escape characters are built with `chr()`.

## The real-file corpus

`real_files_v2.json` pins 52 source distributions from PyPI by name, version, file name and
SHA-256. They are fetched once into a cache (`GT_READINESS_CACHE`, default
`~/.cache/guardtrellis/readiness_v2`; about 35 MB), so the corpus does not depend on
`sdk/uv.lock` and a dependency bump never moves it. A missing or changed artifact is drift
(exit 2), never a measurement. Text files fall into two slices:

- **python** (`.py`, `.pyi`): 2.72M lines.
- **non_python** (Markdown, reStructuredText, text, YAML, JSON, TOML, cfg and ini files,
  lockfiles, shell scripts, Makefiles, Dockerfiles, notebooks, `.env` files, recorded HTTP
  cassettes): 0.50M lines, including 34k lines of lockfiles and 38k of YAML.

Two groups:

- **tuned** (21 distributions, 2.54M lines): false positives found here shaped the
  documented-example rules (x-run placeholders, private-key markers, Slack's zero-ID
  webhook placeholder).
- **held_out** (31 distributions, 0.69M lines): not inspected before those rules were
  fixed. In the wheel-only corpus it replaced (`real_files_v1`, Python sources of installed
  packages) held_out had no blocking finding even with the controls off, so it could not
  tell the rules from no rules; with the sdists' tests, docs and cassettes it now has 30
  findings with the controls off and 6 with them on.

`triage_v2.json` records a verdict for every blocking finding under the default detectors
and under every opt-in family, checked by hand. Results at the time of pinning (Python 3.13):

| Configuration | Blocking per 100k lines | Findings | Triage |
| --- | --- | --- | --- |
| Default detectors (gated) | 0.93 | 30 | All true positives: private-key material in test fixtures and documentation (24), AWS key IDs recorded in HTTP cassettes (6) |
| Default, false-positive controls off | 2.67 | 86 | Adds 26 JWTs (19 in recorded cassettes), 25 private-key markers and placeholder envelopes, 2 `ghp_` x-placeholders, the AWS documentation key ID and 2 Slack zero-ID webhooks |
| Every opt-in family | 3.57 | 115 | Adds 85 example or test connection URIs with placeholder or local passwords, all false positives of the frozen connection-string contract |

After the detection boost (the default pack's precise forms of the opt-in families, the
context-anchored Indian PII formats and the new views): formats 32/32, disguises 39/48,
PII 11/11, benign false positives 0, and the same 30 blocking findings on the real-file
corpus (0.93 per 100k lines). The new defaults add no blocking finding there, and one
non-blocking one: a webhook signing secret in a test (`TEST_SECRET = "whsec_..."`, openai
`tests/lib/test_webhooks.py`), reported as `secret_credential_assignment`. AWS's documented
example session token, which the environment-style rule read in google-auth's tests, is now
a documented example.

The rate counts true positives: a private key in a test fixture is a private key, and
agent-default blocks it. `real_file_false_positive_per_100k_lines` is 0.0.

### Non-blocking findings and their ceilings

Findings that warn or redact are counted over the same corpus, so a false-positive
regression in a weak detector shows up even though it never blocks:

| Configuration | Non-blocking per 100k lines | Findings | By class |
| --- | --- | --- | --- |
| Default detectors | 48.07 | 1,550 | `pii` 1,352 (1,314 email addresses), `invisible` 172, `secret_weak` 26 (JWTs) |
| Every opt-in on | 53.18 | 1,715 | `pii` 1,409, `invisible` 172, `secret_weak` 134 (98 credential assignments, 10 bearer tokens, 26 JWTs) |

`ceilings_v2.json` holds each count plus 5%, rounded up: 1,628 and 1,801 findings, and
`secret_weak` 28 and 141. A run over any ceiling fails (exit 1), and
`tests/test_readiness_v2.py` checks the same ceilings when the corpus is in
`GT_READINESS_CACHE` (or with `GT_READINESS_FETCH=1`). Lower a ceiling when a fix lowers
its count; raise one only with the reason in the commit. Before the placeholder fix in the
re-review of #15, every opt-in on gave 2,206 findings (68.41 per 100k lines), 625 of
them `secret_weak`: 553 credential assignments and 46 bearer tokens, almost all
placeholders such as `test-api-key` and `password123`. Reporting passphrases (a word
phrase with no placeholder or credential word in it, such as
`correct-horse-battery-staple`) added 10, all false positives on inspection: test values
such as `should-not-propagate` and `Bearer intentional-override`, and one docstring word.
Requiring four words, or a word in mixed case, and reading an unquoted phrase followed
by more words as prose, removed 9 of them again; `certificate-subject-never-visible`
remains. The limits this leaves are in [known_misses.md](known_misses.md).

## CI hook-up (for the integrator)

Add a step after "Reproduce frozen evaluations" in `.github/workflows/sdk.yml`, on the
Linux / Python 3.12 job only. It needs network access to `files.pythonhosted.org` on a cache
miss; cache the artifacts between runs:

```yaml
- uses: actions/cache@v4
  if: matrix.os == 'ubuntu-latest' && matrix.python == '3.12'
  with:
    path: ${{ runner.temp }}/readiness-cache
    key: readiness-v2-${{ hashFiles('sdk/evaluation/readiness_v2/real_files_v2.json') }}
- name: Readiness evidence (detection)
  if: matrix.os == 'ubuntu-latest' && matrix.python == '3.12'
  env:
    GT_READINESS_CACHE: ${{ runner.temp }}/readiness-cache
  run: >-
    uv run --frozen python evaluation/readiness_v2/run.py
    --out "${{ runner.temp }}/evidence/detection.json"
    --report "${{ runner.temp }}/readiness-report.json"
# Only a clean run (exit 0) writes the evidence, and only then is it uploaded.
- uses: actions/upload-artifact@v5
  if: matrix.os == 'ubuntu-latest' && matrix.python == '3.12'
  with:
    name: evidence-detection
    path: ${{ runner.temp }}/evidence/detection.json
```

The gate job then copies the artifact to `gates/evidence/detection.json` before running
`scripts/readiness_score.py`. Takes about 70 seconds. With `GT_READINESS_CACHE` set, the
SDK test suite also runs the pinned-corpus ceiling test (about 70 seconds more); without
the corpus it is skipped and the run above enforces the same ceilings.
