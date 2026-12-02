# GuardTrellis end-to-end suite

Black-box tests of everything a user or an agent host touches: the `guardtrellis` command
(`check`, `check --protocol 1`, `hook`, `install`, `uninstall`, `upgrade`, `doctor`,
`version --json`, `fingerprint`), the host configs `install` writes, the audit log, the
install script, and real agent hosts. The suite never imports the SDK: an import hook
refuses `import guardtrellis`, and expected outcomes come from the protected spec files,
not from SDK code.

## Running it

```sh
python e2e/run.py                                  # fast tier, this checkout's SDK
python e2e/run.py --tier full                      # every scenario
python e2e/run.py --tier real-hosts                # Claude Code / Codex CLIs, if installed
python e2e/run.py --binary dist/guardtrellis/guardtrellis      # a frozen binary or RC
python e2e/run.py --binary "uv run --project ../other/sdk guardtrellis"
python e2e/run.py --junit junit.xml --report e2e/reports/matrix.md --readiness e2e/reports/enforcement.json
python e2e/run.py -k "claude-code and PostToolUse" -- -x   # pytest options after --
```

It needs Python 3.11+ and pytest (without pytest it re-runs itself through `uv run --with
pytest`). With no `--binary` it runs `uv run --project sdk guardtrellis`; a `uv run`
command line is resolved once to the console script it runs. Exit status is pytest's.

| Tier | What | Time |
| --- | --- | --- |
| `fast` | Everything below, the matrix as a stratified sample (every host event, every host x policy x class, every disguise, every hostile case) | a few minutes |
| `full` | The whole matrix (about 4,800 scenarios, every corpus disguise on every variant) and every fail-closed case | an hour or so |
| `real-hosts` | Drivers for installed host CLIs against the loopback recorder; writes `e2e/evidence/` | minutes |

Environment:

- `GT_E2E_SYSTEM_SCOPE=1`: also run scenarios that write system paths (managed scope,
  managed config floor, Codex managed hooks). Only on a disposable machine whose system
  paths are root-owned as the product requires; CI does not set it.
- `GT_E2E_INSTALL_SH=/path/to/install.sh`: test that installer instead of this checkout's.
- A real GuardTrellis config in this account (`~/.config/guardtrellis/config.toml`, read
  from the account's home, which no sandbox can redirect) stops the run unless you pass
  `-- --e2e-allow-real-config`.

## How a scenario is judged

1. **Isolation.** Each test gets a fresh temporary HOME, `XDG_*` directories, TMPDIR and a
   git project, and an environment built from scratch around them. The isolation guard
   snapshots the real host configs, GuardTrellis's own directories, system locations and
   the checkout around every test and fails it on any change. It never writes to them.
2. **Config.** `guardtrellis install <host>` writes the hook config; the host emulator reads
   that file, so the scenario exercises exactly what install wrote.
3. **Event.** A canary (a synthetic secret in a real shape, unique per run, possibly
   disguised as the readiness corpus disguises it) is planted where the host carries it.
4. **Host.** The emulator (`hosts/<host>.py`) spawns each configured command as the host
   does and applies the host's documented semantics (`docs/spec/host-capabilities.md`):
   exit codes, `onFailure`, `failClosed`, timeouts, output replacement and its limits. It
   returns the egress: what reaches the model, what runs, what the user sees.
5. **Oracle.** `harness/spec.py` computes the expected outcome from `docs/spec/` only:
   `decision-table.json`, its gap table, `hook-cli.md` and `host-capabilities.md`. The
   observed outcome (blocked, redacted, warned, allowed) must match. Where the host can
   block or redact, no planted value may reach the model in any normalised form, whole or
   in part (any 8 consecutive characters of a random part); nothing planted may ever appear
   on the hook's stdout or stderr, in a file the binary wrote or created under the
   scenario's root (the audit log included), or in a new file in the system temp dirs.
6. **Robustness.** Large answers go through a non-blocking stdout pipe read late, with
   `PYTHONUNBUFFERED=1`; hostile tool output (huge numbers, `1e999`, deep nesting) must not
   turn redaction off; malformed, truncated and oversized events fail closed.
7. **Gaps.** Gaps come only from the spec: decision-table.md's "What the table leaves
   unprotected" (and, when the hook cannot run, host-capabilities.md's "If the hook fails"
   cells). The documented outcome is asserted and the test is reported as `xfail`
   "documented gap", never as a pass; a row saying a block may not be enforced (Cursor's
   read deny) makes the scenario a gap even when the emulator enforced it. Protection the
   table cannot deliver without a row saying so is a failure.
8. **Self-tests.** `e2e/selftest/leaky_gt.py` wraps the binary and leaks in one way per mode
   (echoed output, `{}`, stderr with JSON escapes, a debug log in HOME, a file in the system
   temp dir, partial redaction, allowing unreadable input, letting disguises through); each
   mode must fail a scenario, and a binary that always exits 1 must fail every category.

Every command `hook-cli.md` defines is required. A missing or broken one makes its tests
fail, so a broken or mistyped `--binary` fails the run in every category (a self-test checks
this). `--allow-missing` turns that into skips for local work; CI never passes it.

The Copilot `postToolUse` warn cases are strict xfails while the spec contradicts itself:
decision-table.json lets that event warn, but host-capabilities.md gives it no channel for
a notice (int-fix1 E3).

## Reports

- `--junit`: JUnit XML.
- `--report FILE`: a markdown matrix of host x event x policy, each cell blocked,
  redacted, warned, allowed, gap, spec conflict or FAIL, with the other scenarios
  (lifecycle, self-protection, fail-closed, robustness, delivery, performance) below; all
  results as JSON beside it.
- `--readiness FILE`: evidence for `scripts/readiness_score.py` (copy it to
  `gates/evidence/enforcement.json`), with a `coverage` section stating, per host and
  channel, the tier and exactly what it rests on. A channel is `contract-tested` when every
  matrix, fail-closed and robustness result for it passed, none pending or in conflict,
  and at least one matrix scenario passed protected; `verified` when it also has a passing
  real-host result with a passing positive control, from the same run (`--with-real-hosts`)
  or from a fresh `e2e/evidence/` file for the same binary version; `none` otherwise.
  Documented gaps never count.

## Layout

| Path | What |
| --- | --- |
| `run.py` | The entry point |
| `conftest.py` | Options, the binary under test, sandboxes, the isolation guard, reports |
| `harness/spec.py` | The oracle, from `docs/spec/` |
| `harness/canaries.py`, `harness/leaks.py` | Planted values and the normalised leak search |
| `harness/payloads.py` | Host payloads from `tests/fixtures/hosts`, checked against `docs/spec/hosts` |
| `harness/matrix.py`, `harness/scenario.py` | The scenario matrix and its judgement |
| `harness/recorder.py`, `harness/realhosts.py` | Loopback model recorder and real-host drivers |
| `hosts/` | One emulator per host |
| `tests/` | The suite; `test_emulators.py` and `test_judge.py` test the harness itself |
| `evidence/` | Real-host evidence files |

## Extending it

- A new host event in `decision-table.json` fails `test_payloads` until it has a variant in
  `harness/payloads.py` (and its host emulator handles it).
- A new gap row in `decision-table.md` fails `test_oracle` until `GAP_RULES` maps it.
- A new finding class needs a canary shape in `harness/canaries.py`.
- Arms (Wave 2) get drivers beside the host emulators; release candidates (Wave 4) run
  through `--binary`.

## Safety

Tests write only inside their sandboxes (the leaky self-test binary also writes files it
names itself into a directory it creates in the system temp dir, and removes them).
Every writing install-family command line is dry-run once per run first, and refused if
the dry run names a real home outside the binary's own path. Links the suite plants are created by the test
and point inside its sandbox. Hook commands are spawned; tool calls are never executed by
the emulators (only an allowed Read is simulated by reading a planted file).
