# Check one local fixture

Added in `0.1.9` through [#78](https://github.com/sahilmathur254/guardtrellis/issues/78).
See [PyPI](https://pypi.org/project/guardtrellis/0.1.9/) for availability.
The `0.1.8` package has no CLI. From this checkout, install into an activated
environment with `python -m pip install -e .`, or use the repository's locked `uv sync`.
Both `guardtrellis check` and `python -m guardtrellis check` use the same core implementation;
optional provider dependencies and credentials are unnecessary. No network requests occur.

```sh
guardtrellis check --file fixture.txt --stage retrieval --policy privacy --format json
python -m guardtrellis check --stdin --stage retrieval --policy secrets --connection-strings
```

Select exactly one source (`--file PATH` or `--stdin`), one explicit `--stage`
(`input`, `output`, `retrieval`, `tool`) and one `--policy`. `secrets` blocks selected secret
signatures. `privacy` blocks secrets first, then redacts supported personal details.

In 0.3.x an ordinary `check` runs the SDK's `legacy-0.2` detector profile, so a 0.2.1
command line decides exactly as it did, and `--stripe-keys` keeps its 0.2.2 meaning (#117).
`--profile default` opts in to the current detector pack (`SecretScanner(profile="default")`),
which finds more and also **warns**: see [the three examples](#default-strict-and-legacy-examples).

There is no default/empty policy, automatic stdin selection, payload argument, recursive
scan, manifest, custom scanner/action or file rewrite. `tool` is a text-scanning stage;
tool schema checks and authorization remain with `ToolGuard` and its host.

| Option | Default and meaning |
| --- | --- |
| `--profile legacy-0.2\|default` | `legacy-0.2`: the 0.2.1 detectors. `default`: the current detector pack, with weak formats that warn. |
| `--connection-strings` | Absent/false. Explicitly enable BLOCK-only supported PostgreSQL/MongoDB credential URIs. |
| `--stripe-keys` | Absent/false. Select the bounded Stripe account-key detector with BLOCK under either policy (as in 0.2.2, #117). |
| `--phone-mode contiguous\|formatted` | `contiguous` under `privacy`; invalid with `secrets`, including an explicit `contiguous`. |
| `--format text\|json` | `text`; affects metadata only. |
| `--output metadata\|checked-text` | `metadata`; checked text requires non-terminal stdout. |
| `--help` / `-h`, `--version` | Use alone, optionally after `check`; no input is read. |

Valued options may use `--name=value`; the flags `--stdin`, `--connection-strings` and
`--stripe-keys` take no value. Unknown, repeated, abbreviated, conflicting and invalid
options reject before reading input, even if help or JSON was also requested.
Configuration is independent of environment variables. Source paths can still be exposed
by the caller's shell tracing or CI logs.

## Reports and checked delivery

Default output contains only metadata. Human reports contain the selected stage, action,
finding count and static finding codes. JSON is one UTF-8 line with final LF, using exactly:

```json
{"report_version":1,"sdk_version":"0.1.9","stage":"retrieval","policy":"secrets","options":{"connection_strings":false,"phone_mode":null},"result":{"action":"allow","stage":"retrieval","findings":[],"trace":[{"scanner":"secrets","scanner_index":0,"action":"allow","revision_before":0,"revision_after":0}]},"error":null}
```

Without `--stripe-keys` and `--profile default` the report is exactly that version 1.
Selecting either makes it `report_version: 2`, with the same top-level keys; `options` adds
`"stripe_keys":true` and/or `"profile":"default"` (never a false or `legacy-0.2` form), and
human reports end with ` stripe_keys=true` and/or ` profile=default` before the LF,
including wrapper-error reports. A strict version-1 consumer such as the
[CI example](../examples/cli_ci.py) rejects every version-2 report.

`result` is the SDK's `Result.diagnostics()` structure. A wrapper error sets `result` to
null and `error` to `{"code":"STATIC_CODE"}`. An SDK ERROR keeps SDK diagnostics in `result`
and leaves `error` null. No report contains source/checked text, replacements, source paths,
argv, environment values, exception messages or timings. Offsets and counts are still
potentially sensitive metadata. See [the accepted contract](policy_testing_design.md)
for the full static error-code set and failure precedence.

`--output checked-text` sends the report to stderr and accepted UTF-8 bytes to stdout.
The command buffers and bounds both, then writes and flushes the report before releasing
payload bytes. Stdout is exactly `result.require_text()` with no added newline. BLOCK and
ERROR produce no checked text. A direct TTY destination rejects before input reads, even
for empty or blocked content. There is no unsafe-terminal override. Accepted escape
sequences remain unchanged in a pipe/file; a later renderer is the host's responsibility.

An output failure exits 3. A metadata failure withholds all payload; a payload failure can
leave a prefix after a successful scan record. No second report is appended. Always discard
checked stdout on nonzero exit; the scan record alone does not prove successful delivery.
Successful writes/flushes guarantee a complete report; a broken channel may contain only
a partial record. Failed standard streams are neutralized for interpreter cleanup.

| Exit | Meaning |
| --- | --- |
| 0 | ALLOW, REDACT or WARN of a complete check; also help/version. A WARN still delivers the text. |
| 1 | BLOCK. |
| 2 | Invalid command/configuration/source, input I/O, encoding or ingress bounds. |
| 3 | SDK ERROR, an incomplete check, wrapper/runtime/output/report failure. Overrides ordinary 0/1/2. |
| 130 | Handled KeyboardInterrupt, including failure of its best-effort report. |

**An incomplete check never passes.** When the result would be ALLOW, WARN or REDACT but a
finding says the check did not cover the whole text (`coverage_partial_*`, a `*_limit_exceeded`
or `*_budget_exceeded` code, a deadline, a `*_error` scan failure: the editor protocol's
`incompleteCode`), the command exits 3 and writes no checked text; the report still carries
the SDK's action and the codes. This holds in both profiles; in practice only
`--profile default` reports partial coverage (`coverage_partial_encoded`, when more than 256
encoded-looking runs exhaust the encoded pass). A BLOCK with such a code stays exit 1.

Configuration failures always use one static ASCII stderr line and empty stdout, even
with `--format json`. Once configuration is valid, input/runtime errors retain the selected
report format and output channel. Unexpected failures after entry are sanitized.
Shell launch errors or broken imports before entry are outside this report contract.

## Bytes, files and deadlines

Input is strict UTF-8, at most 400,000 bytes and 100,000 Python characters. The reader
consumes at most 400,001 bytes. Invalid UTF-8/surrogate encodings reject. Empty input is
valid. BOM, CRLF/LF, NUL and Unicode are preserved without normalization. Files must be
regular both before opening and at descriptor validation; symlinks to regular files are
allowed. This is no filesystem sandbox or immutable snapshot. Interactive stdin rejects;
a selected pipe requires EOF.

Reports are at most 128 KiB including their final LF. Checked output is at most 400,000
bytes/100,000 characters. Overflow becomes a compact static error rather than truncating
findings or text. The fixed Guard uses the existing scanner finding and URI work budgets.
`--stripe-keys` also inherits the SDK's Stripe limits (100,000 characters, 255-character
candidates, 256 candidate attempts; see [the Stripe guide](stripe_keys.md)). URI and Stripe
work exhaustion is SDK ERROR (exit 3), distinct from ingress overflow (exit 2).

The CLI opens input files read-only. **Never redirect stdout or stderr to that input or an
alias:** shells can truncate it before Python starts. Use process capture or a distinct
destination, then check the status. The CLI cannot restore prior shell truncation.

There is no built-in hard I/O or whole-command deadline. A stalled pipe, output consumer,
or changing filesystem can block. The host owns a process timeout, termination and reaping;
the [CI example](../examples/cli_ci.py) uses `subprocess.run(..., timeout=15)` for this boundary.
External termination retains platform-specific status. It is separate from handled Ctrl-C.

## Default, strict and legacy examples

The same JWT (a weak format) through the three ways of running `check`. `$TEXT` holds
`token eyJ...` (a JWT) and a final LF; stdout is the checked text, stderr the report.

**Legacy (the ordinary command, or `--profile legacy-0.2`).** The 0.2.1 detectors do not
read JWTs:

```sh
printf '%s\n' "$TEXT" | guardtrellis check --stdin --stage input --policy secrets --output checked-text
```

- exit status: `0`
- stdout: the text, unchanged
- stderr: `stage=input action=allow findings=0 codes=`

**Default (`--profile default`).** The current pack finds the JWT and warns:

```sh
printf '%s\n' "$TEXT" | guardtrellis check --stdin --stage input --policy secrets --profile default --output checked-text
```

- exit status: `0`
- stdout: the text, unchanged
- stderr: `stage=input action=warn findings=1 codes=secret_jwt profile=default`

A warning still delivers the text. The same holds for the other weak formats of the default
pack (Google API keys, AWS secret keys after their keyword, environment-style passwords,
bearer tokens, Datadog keys). A prefixed key the pack blocks, such as an OpenAI key, exits 1
with empty stdout instead.

**Strict.** To withhold a warning, decide from the report, not the exit status: with
`--format json`, use the text only when the exit status is 0 and `result.action` is `allow`
(for `redact`, run with `--output checked-text` and take stdout). Metadata mode delivers
nothing:

```sh
printf '%s\n' "$TEXT" | guardtrellis check --stdin --stage input --policy secrets --profile default --format json
```

- exit status: `0`
- stdout: one JSON report line whose `result.action` is `"warn"` and finding `secret_jwt`:
  the gate refuses it
- stderr: empty

The [CI example](../examples/cli_ci.py) is such a gate: it accepts only exit 0, empty stderr,
a version-1 report and `allow` with no findings. In Python, `SecretScanner(weak_action=Action.BLOCK)`
blocks the weak formats instead.

## Strict PII CI and limitations

REDACT exits zero because the transformed value is accepted. For a zero-findings gate,
retain `privacy` and inspect the report; changing to `secrets` removes PII coverage.
The bounded [Python CI example](../examples/cli_ci.py) requires exit 0, empty stderr, a
complete version-1 report matching the selected stage/policy/options, ALLOW and no findings.
It rejects malformed/duplicate/mismatched/error reports and prints no captured content:

```sh
python examples/cli_ci.py fixture.txt
```

The CLI preserves the [connection-URI grammar and exclusions](connection_strings.md).
URI passwords can pass the default secrets policy; enable `--connection-strings` explicitly.
The privacy policy without that option can redact only an incidental email-like URI portion.
Raw escaped JSON remains raw; decoding belongs to the application. No driver validation,
database connection or guarantee about arbitrary secrets is added. Detection and delivery
remain distinct, as in the [control coverage](coverage.md) and [limitations](limitations.md).

If the command is unavailable, verify `python -m pip show guardtrellis` in the active
environment and reinstall the intended version. `python -m guardtrellis --version` avoids
a stale console launcher but still needs a working installation and dependencies.
Supported native CI targets remain Linux Python 3.11–3.14, macOS and Windows. Both wheel
and sdist installed launchers run byte-protocol smokes outside the checkout; local macOS
results alone do not establish native Windows success.

See the [local validation record](cli_validation.md) for executed checks, connection-URI
comparison results and the remaining native-platform gate.
