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
| 1 | A listed format or disguise regressed, a known miss is now caught, the benign corpus produced a finding, a real-file finding is untriaged, or the real-file rate is over `--max-blocking-per-100k-lines` (default 1.0, as in `gates/thresholds.toml`) | Not written; a stale file is removed |
| 2 | The real-file corpus does not match its manifest | Not written; a stale file is removed |
| 3 | `--no-real-files`: a partial run | Not written; a stale file is removed |

`--report` always gets the diagnostics, in a shape a gate cannot score. Evidence and
report hold codes, counts, case ids and file locations, never matched text.

## What is measured

| Metric | Corpus | Configuration |
| --- | --- | --- |
| `secret_formats_caught_default` / `_total` | `corpus.secret_cases()`, 32 formats | Each format under the profile it is documented in: the default `SecretScanner()`, or its opt-in family (`stripe_keys`, `connection_strings`, `extended_uris`, `credential_assignments`) |
| `disguises_caught_default` / `_total` | `evasion_cases()`, `pii_evasion_cases()` (expected caught) and `known_miss_cases()`, `pii_known_miss_cases()` (expected missed, listed in [known_misses.md](known_misses.md)) | Default `SecretScanner()` / `PIIScanner()`; caught means a covering finding of the right class and a redaction that removes the disguised value |
| `pii_cases_caught_default` / `_total` | `pii_cases()`, 11 cases | `PIIScanner(formats=[format])`; five of the formats are on by default |
| `benign_false_positives` | `benign_cases()`: hashes, lockfiles, images, certificates, code that names credentials, documented examples | Every secret family, every PII format, invisible characters; any finding counts |
| `real_file_blocking_per_100k_lines` | The pinned real-file corpus below | Default detectors; a finding blocks if agent-default blocks its class on a file read (`secret`, `over_cap`, `scan_error`) |

Every credential-shaped value is generated at run time from a fixed seed; no file here
holds one, and invisible or escape characters are built with `chr()`.

## The real-file corpus

`real_files_v1.json` pins the text files (`.py .pyi .md .txt .toml .cfg .json .yaml .yml
.ini .rst`) of 52 distributions locked by `sdk/uv.lock`: 1.62 million lines, 6,779 files.
Each distribution's version, file count, line count and a SHA-256 over its paths and file
hashes are recorded, so any change to the corpus is detected (exit 2) rather than measured.

- **tuned** (21 distributions, 1.36M lines): the default profile's documented-example rules
  were shaped by triaging blocking findings here.
- **held_out** (31 distributions, 0.27M lines): not inspected until those rules were fixed.

`triage_v1.json` records a verdict for every blocking finding, under both the default
detectors and every opt-in family. The rate in the evidence uses the default detectors;
`details.real_files.groups` also reports every opt-in family, and each group separately.

Results at the time of pinning (Linux, Python 3.12):

| Configuration | tuned | held_out |
| --- | --- | --- |
| default | 0 blocking | 0 blocking |
| every opt-in family | 6 (0.44 per 100k lines), all false positives | 0 |

Before the rules, the default detectors gave 10 blocking findings on the tuned group, all
false positives: two `ghp_` + `x`-run placeholders in a test file, and eight private-key
markers in code (a header closing a string literal, a comment ending in `...`, an envelope
whose body is `<key bytes>`). The six that remain with every opt-in on are docstring URIs in
`pydantic/networks.py` whose password is the word `pass`: the connection-string contract
blocks any URI with a password, placeholders included, by design.

## CI hook-up (for the integrator)

Add a step after "Reproduce frozen evaluations" in `.github/workflows/sdk.yml`, on the
Linux / Python 3.12 job only (the pin is for that environment):

```yaml
- name: Readiness evidence (detection)
  if: matrix.os == 'ubuntu-latest' && matrix.python == '3.12'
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
`scripts/readiness_score.py`. Takes about 25 seconds.
