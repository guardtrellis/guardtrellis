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
python e2e/run.py --tier real-hosts                # Claude Code, Codex, Copilot CLIs (missing ones fail)
python e2e/run.py --binary dist/guardtrellis/guardtrellis      # a frozen binary or RC
python e2e/run.py --binary "uv run --frozen --project ../other/sdk guardtrellis"
python e2e/run.py --junit junit.xml --report e2e/reports/matrix.md --readiness e2e/reports/enforcement.json
python e2e/run.py -k "claude-code and PostToolUse" -- -x   # pytest options after --
```

It needs Python 3.11+ and pytest (without pytest it re-runs itself through `uv run --with
pytest`). With no `--binary` it runs `uv run --frozen --project sdk guardtrellis` (never
re-locks); a `uv run` command line is resolved once to the console script it runs. Exit
status is pytest's. Each run gets a fresh HOME and `XDG_*` directories under the temp dir
(removed at the end; the real home stays known as `GT_E2E_REAL_HOME` for the checks), so
nothing the suite starts can write the real home through them.

On Linux, run it as root (`sudo`, as CI does): every run of the binary is then confined
(below). Without root, on macOS or on Windows it runs unconfined, best effort.

| Tier | What | Time |
| --- | --- | --- |
| `fast` | Everything below, the matrix as a stratified sample (every host event, every host x policy x class, every disguise, every hostile case) | a few minutes |
| `full` | The whole matrix (about 4,800 scenarios, every corpus disguise on every variant) and every fail-closed case | an hour or so |
| `real-hosts` | Drivers for installed host CLIs against the loopback recorder, through the arms' routes; writes `e2e/evidence/` | 10 to 20 minutes |

Environment:

- `GT_E2E_REQUIRE_CONFINE=1` (CI): fail at once if confined runs are not available, and
  fail any scenario whose outside-write check was incomplete.
- `GT_E2E_NO_CONFINE=1`: run unconfined (best effort).
- `GT_E2E_SYSTEM_SCOPE=1`: also run scenarios that write system paths (managed scope,
  managed config floor, Codex managed hooks). Only on a disposable machine whose system
  paths are root-owned as the product requires, and only unconfined (with
  `GT_E2E_NO_CONFINE=1`): a confined run cannot write root-owned paths, so in confined mode
  these tests are excluded and the report lists each with that reason. CI does not set it.
- `GT_E2E_INSTALL_SH=/path/to/install.sh`: test that installer instead of this checkout's.
- `GT_E2E_COPILOT_CACHE=/path`: a Copilot CLI cache filled beforehand (otherwise the suite
  fills one per session; see "Real hosts").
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
   scenario's root (the audit log included; in its contents, compressed or not, its path
   below the root, a link's target or its extended attributes), or in a file written
   outside it. Compressed data (gzip, zlib, bz2, xz, zip members, zstd where Python has
   it) is decompressed two levels deep, on one budget per search (64 MiB in all, every level,
   member and base64 run counted; 256 zip members): when it runs out, the scenario's check
   is incomplete, which fails it where a full check is required. Each search runs in a
   child with an address-space limit, so no bomb can press on the machine.
   **Outside the root, confined** (`harness/confine.py`, `harness/confine_run.py`; Linux as
   root, CI's mode and required there): every hook, install, delivery, performance and
   real-host run happens in fresh mount, PID and IPC namespaces whose whole filesystem view
   is overlays: every real filesystem, read-only ones included, is the lower layer of an
   overlay with a fresh upper layer (so a unix socket there cannot be connected to: af_unix
   finds it through the overlay's own inode; a self-test pins this for `/tmp` and for a
   read-only mount); `/dev`, `/dev/shm` and `/run` are fresh tmpfs (anyone may write them, so a write
   there is captured, not refused; the host's sockets under `/run` are not there); `/proc`
   is the namespace's own and `/sys` read-only. Only the scenario's root is bound writable.
   The command runs in a new session, with no controlling terminal and no tty or pty
   device, its stdin, stdout and stderr always pipes (so it can neither write to nor type
   into the terminal that started the suite: a self-test runs it under `script`), chrooted
   there as an unprivileged uid with no capabilities at all (the bounding set emptied,
   `no_new_privs`), so `open_by_handle_at` and the like are refused. The directories above
   what runs need are made searchable by others in the overlay only, never on disk, and
   only for trusted paths: the binary under test as the suite resolved it, the suite's own
   interpreter and checkout, and what a test registers for its own fakes (never a path
   from a config the binary wrote); a Python program's venv and import path are read from
   its `pyvenv.cfg` and `.pth` files, never found by running anything as root. The
   account database names the sandbox's HOME as that uid's home, so a home found through
   `pwd` is the sandbox's too. Each run gets a fresh session keyring, and the uid's user and
   persistent keyrings are emptied before and after it. Hook, install, delivery and
   performance runs also get their own network namespace with only loopback up, so neither
   a host listener nor an abstract unix socket can be reached. Real-host CLIs keep the
   network (they need the recorder): their network-leak check is reported "not covered".
   When the command exits, every process left is killed and the upper layers, `/dev` and
   `/run` are listed: every file, link, deletion or new directory there is a write outside
   the sandbox, which fails the scenario whether or not it holds a canary, and each is
   searched for the canaries, in its bytes, its path, a link's target and its xattrs. The
   capture tmpfs is limited (256 MiB; `/dev` 64, `/run` 16), and so is each sandbox, a
   tmpfs of 256 MiB at most: filling one fails the scenario, saying so. Each run's core-size
   limit is 0, soft and hard. Detection never depends on what the command prints or returns, and
   nothing it writes outside reaches the disk. A run of the binary outside any scenario
   (an install, a delivery run) that writes outside fails its test.
   **Unconfined** (non-root Linux, macOS; best effort, never CI): the real home (its
   top-level files and the `.config`, `.local/state`, `.local/share`, `.cache` and macOS
   `Library` trees, two levels down), new files under the temp dir, `/dev/shm` and
   `/var/log` are watched around each scenario, appended files included, and files there
   holding a canary fail it. Each place has its own budget; a place over budget, or one
   this user could write but cannot list, marks the scenario's check `unchecked`, and the
   run summary and the report say the check was partial. Nothing is capped silently.
   Either way, the run fails if GuardTrellis's own directories in a real home
   (`~/.local/state/guardtrellis` and the like) appear or change during it.
6. **Robustness.** Large answers go through a non-blocking stdout pipe read late, with
   `PYTHONUNBUFFERED=1`; hostile tool output (huge numbers, `1e999`) must not turn
   redaction off; malformed, truncated, oversized and wrongly shaped events (an event name
   contradicting `--event`, or a field of the wrong type) and unknown events fail closed.
   Events nested 200 levels deep (accepted and scanned), 201 and 3,000 (not read) are
   measured as the spec counts (brackets outside strings, the event itself as one). An
   unread event gets the policy's `scan_error` action (blocked where the policy blocks;
   under audit the host's warning or plain allow, exit 0: audit never blocks) and its code
   in the audit record: `event_too_deep`, `event_too_large`, `event_invalid_json`,
   `event_bad_shape` or `event_unknown`, each read from `hook-cli.md`'s text. A binary
   that does not speak the requested protocol cannot decide under any policy, audit
   included, and must name the protocol and `guardtrellis install <host>`. A secret that
   is a key of structured tool output is masked like a value; a withheld output keeps none
   of the original's keys; invisible characters alone are removed exactly, never capped.
7. **Gaps.** Gaps come only from the spec: decision-table.md's "What the table leaves
   unprotected" (and, when the hook cannot run, host-capabilities.md's "If the hook fails"
   cells). The documented outcome is asserted and the test is reported as `xfail`
   "documented gap", never as a pass, and only when nothing else is wrong: leaks, exit
   codes, stdout shape and a missing binary are checked first and fail the test. A row
   excuses only the exact host event it names, and a row about a host's own tools (Claude
   Code's output-shape row, Cursor's non-MCP output row) never excuses MCP output. A row
   saying a block may not be enforced (Cursor's `beforeReadFile` denial) makes the scenario a gap even
   when the emulator enforced it. Protection the table cannot deliver without a row saying
   so is a failure. The git row (a host config reverted by a branch switch, a merge...) is
   about self-protection: it names no host event, so it excuses no channel's scenario.
8. **Concurrency** (`harness/concurrency.py`). Eight hook calls run at once (a confined
   driver starts them all, then writes every event at once), each a different host, event
   and policy so its audit record is told apart without an id: each leaves exactly one
   whole record (or, as `hook-cli.md` allows, none with `lock_timeout` on stderr, which the
   note counts). Eight more are each killed with SIGKILL the moment their stdout is
   readable: the record is written before the answer, so each keeps it.
9. **Self-protection.** Edits of a hook config or the binary, wrappers and shells
   `hook-cli.md` follows, and git commands whose pathspec covers a tracked host config are
   denied; git discards only while the config differs from its index entry; reading the
   config and ordinary git are allowed (precision first). Forms it lists as not followed
   are a known limit (xfail) when they get through. Branch switches and merges are the git
   row of the gap table: allowed, and `doctor` must fail once they reverted the config.
10. **Self-tests.** `e2e/selftest/leaky_gt.py` wraps the binary and leaks in one way per mode
   (echoed output, `{}`, stderr with JSON escapes, a debug log in HOME, a new or appended
   file outside the root, partial redaction, allowing unreadable input, a bare exit 2 on
   MCP output, letting disguises through, the original's keys in a replacement, the audit
   record after the answer, two records for one call); each mode must fail a scenario, gap
   and warn-only cases included, one through the config `install` writes. A binary that
   always exits 1 must fail every category, gap cases included.

Every command `hook-cli.md` defines is required. A missing or broken one makes its tests
fail, so a broken or mistyped `--binary` fails the run in every category (a self-test checks
this). `--allow-missing` turns that into skips for local work; CI never passes it.

Host rules from the spec that decide outcomes: Copilot `postToolUse` applies a
`modifiedResult` only with `resultType: "success"` and shows `additionalContext` to the
model; Cursor `postToolUse` replaces MCP output only and shows `additional_context` for
every tool; a failed hook blocks where its event's "If the hook fails" cell says the arm's
entries make it (Claude Code before an action and Codex 0.173+ on every event with
`onFailure: "block"`, Cursor with `failClosed`, Copilot's crash on `preToolUse`).

## Quickstarts

`tests/test_quickstarts.py` runs each agent host's page in `docs/quickstart/` as written:
every `sh` block marked `<!-- quickstart: run -->`, verbatim and in order, in one shell, in a
fresh confined sandbox, from an empty home. Only `curl` and `gh` are stand-ins (there is no
release yet): `curl` serves this build's release assets for the page's version (an archive
running the binary under test, its `SHA256SUMS`, and `install/install.sh` pinned to them as
a release pins it), and `gh attestation verify` accepts only this repository, its release
workflow, the page's tag and those assets, without a Sigstore check. The page's
`<!-- quickstart: try ... -->` block then goes through the hooks the page installed, by the
host's emulator: a prompt must be blocked, a tool's output masked, and the page's made-up
token must reach neither the model, the hooks' output nor the audit log. A broken page (no
connect step, another version, another tag) fails, and so does a tested page with a shell
block not marked to run. With real hosts, `test_codex_quickstart_blocks_on_real_codex_after_its_trust_step`
runs the Codex page's commands, then the real Codex CLI with its hooks trusted (standing in
for the page's interactive `/hooks` step): the page's prompt is blocked, a benign one gets
through. VS Code's page has no test (editor commands). `scripts/evidence/docs.py` counts the
pages whose tests passed (Codex's only with its trust step).

## An application that uses the SDK

`apps/support_bot/support-bot` is a small customer-support chatbot written the way a customer
would write one with the `guardtrellis` package: a help-document search, a model, one tool
(an order lookup) behind `ToolGuard`, a streamed answer and a log file. It uses only the
package's public names and the standard library, so it needs nothing the suite's environment
lacks. `tests/test_app_support_bot.py` starts it as a server process of its own, with a home
inside the test's sandbox and the Python behind the console script under test (this
checkout's for a frozen binary, which has no package), and talks HTTP to it. The model and
the order service are recording stand-ins on 127.0.0.1 (`apps/support_bot/standins.py`).

A test looks at what those stand-ins received, what the customers were sent and what the app
wrote, never at what GuardTrellis says it did. Each secret goes through the same app twice.
With `SUPPORT_BOT_GUARD=off` it must show up in the places the case names, which shows the
search can see it there; with the checks on it must show up nowhere. The harmless twin of
the whole suite is an ordinary conversation that must be, byte for byte, what the app
without checks sends, receives and answers. The app runs unconfined, also in CI: it is the
suite's own program, not the binary under test. It has no `.py` suffix because the suite's
modules never import the SDK (`test_canaries.py` checks each of them) and this program must.

## Real hosts

The real-host tests run only when asked for (`--tier real-hosts`, `--with-real-hosts`),
and a host CLI that is not on PATH then fails. Each installs a route in a sandbox and
runs the host's own CLI against the loopback recorder with a benign control beside every
scenario. Scored scenarios write `e2e/evidence/<host>-<route>-<date>-<os>.json` (gitignored; see
`e2e/evidence/README.md`):

| File | Host and route |
| --- | --- |
| `test_real_hosts.py` | Claude Code through `guardtrellis install` (and Codex managed hooks, with `GT_E2E_SYSTEM_SCOPE=1`) |
| `test_real_host_lifecycle.py` | Claude Code and Codex prompt controls before and after reinstall, upgrade, restart and removal |
| `test_real_host_mcp.py` | Count local MCP tool calls and compare the audit to the model request for arguments, successful results and errors in Claude Code and Codex CLI |
| `test_real_host_policies.py` | Check the audit decision against actual model requests for four Claude Code policies, original and normalised input lengths, and partial scans on Claude Code and Copilot CLI |
| `test_real_host_sessions.py` | Whole conversations in Claude Code, Codex and Copilot, each with and without GuardTrellis: a refused file asked for again another way, a resumed session, several tools at once, huge results, a deleted project, a reinstall halfway, and an ordinary bug fix that must not be interrupted |
| `test_real_hosts_claude_code_outputs.py` | Every built-in tool of Claude Code, those it offers only in a terminal included: a result GuardTrellis withholds is not shown to the model. `WebFetch` fetches `https://example.com/` |
| `test_real_hosts_claude_code_plugin.py` | Claude Code through the arm's plugin (`claude plugin marketplace add arms/claude-code`) |
| `test_real_hosts_codex_user_scope.py` | Codex 0.173+ through `guardtrellis install codex`, hooks trusted for each run (`--dangerously-bypass-hook-trust`). Checks the tool inventory and denies a `view_image` read between two matching controls |
| `test_real_hosts_copilot.py` | Copilot CLI through `guardtrellis install copilot` and the portable `.github/hooks` file |
| `test_real_hosts_copilot_guard.py` | Copilot CLI with a hook that is missing, crashes or hangs under install's guard, each with a control that lets the value through |

The failure checks replace one command in a temporary profile, validate the harmless
trigger against the event schema, restore the original command and retry. Claude Code
and Codex should stop prompts and tool calls on an error exit, an unhandled exception
or a timeout. Codex can withhold a result only after the action runs. Copilot CLI stops
the call on an error exit but lets it run on timeout. Allow about four minutes for
the seven timeouts. Another check follows a nonzero shell exit through Copilot's ordinary
`postToolUse` event. It does not exercise a separate failure event. The policy,
lifecycle and failure checks do not add enforcement credit.

For the MCP checks the CLI launches an inert stdio tool. It asks the recorder for a
fixed result and reports only whether the argument matched the clean control. It
cannot execute a command or open a path supplied by the model. Error text arriving
unchanged is a documented gap, even when a warning is present. These checks do not
increase the score or verify a separate MCP checker integration.

The three route drivers came from the arms' `tests/arms/e2e_drivers`. Pinned CLIs (CI, `npm ci` from `e2e/host-clis/package-lock.json`):
Claude Code 2.1.335, Codex 0.173.0 (no `--full-auto`: the driver turns Codex's own sandbox
and approvals off, the run being confined), Copilot CLI 1.0.119. Copilot unpacks its
runtime (over 300 MiB) into its cache on first start, more than a sandbox or a capture
holds, so the suite fills one cache per session, confined, in a directory of its own under
the temp dir, and every run reads it through `COPILOT_CACHE_HOME`; no limit is raised. The
host CLI runs confined like the binary (so neither it nor its hooks can write the real
home), but its own writes outside cannot be told from its hooks', so each real-host
result's outside-write check is reported as `unchecked`; what reached the model is what it
judges.

## Reports

- `--junit`: JUnit XML.
- `--report FILE`: a markdown matrix of host x event x policy, each cell blocked,
  redacted, warned, allowed, gap or FAIL, with the other scenarios
  (lifecycle, self-protection, fail-closed, robustness, delivery, performance) below; all
  results as JSON beside it.
- `--readiness FILE`: the suite's own reading of the enforcement matrix, with a `coverage`
  section stating, per host and channel, the tier and exactly what it rests on. The gate's
  evidence is not this file: `scripts/evidence/enforcement.py --e2e-report DIR` reads the
  report directory (`junit.xml`, `matrix.json`, this file), checks it is a confined run of
  the checked-out commit, and writes `gates/evidence/enforcement.json`. A channel is `contract-tested` when every
  matrix, fail-closed and robustness result for it passed with its outside-write check
  complete, none pending, at least one protected matrix pass and no hard gap.
  Cursor `tool_output` and Copilot `prompt` remain `none`. The Cursor `beforeReadFile`
  denial remains a documented gap. Only an observed default-policy `preToolUse`
  denial of a sensitive `Read` path can earn `contract-tested` for Cursor `file_read`.
  This cell stays capped even after a real pass. Claude Code's `tool_output` is capped until
  `test_real_hosts_claude_code_outputs.py` passes whole on the same build. A channel without a cap can reach
  `verified` with a real-host pass and a passing positive control from the same run
  (`--with-real-hosts`) or from a fresh `e2e/evidence/` file
  for the same build: `binary_identity` is the frozen binary's sha256, or the git commit
  of the SDK it runs (plus a digest of uncommitted changes), never the version string.
  `none` otherwise. Documented gaps never count.

## Known limits (Wave 3)

From e2e review 6; each is hardening, none a known escape:

- **H2. Sandbox mounts live in the host's mount namespace.** A session killed with SIGKILL
  (or by the OOM killer) leaves its current and template sandboxes mounted as tmpfs under
  the temp dir until reboot; the next session's confined runs overlay them. Planned: run
  the whole root session in its own private mount namespace, so the kernel drops them.
- **H3. The build identity trusts the path the binary's own interpreter prints** for its
  package, then runs git there and hashes the tree as root. A hostile interpreter can point
  it at `/` or `/proc` (a hang, not a write). Planned: accept only a path under the
  interpreter's own prefix or site-packages, hash without following links within a total
  cap, and run git with `core.fsmonitor` off and an explicit `safe.directory`.
- **H4. The "overlay refused" fallback binds a mount read-only.** Writes there are refused
  rather than captured, and a unix socket there would be reachable; it is only a note in the
  run's capture. Planned: a failure under `GT_E2E_REQUIRE_CONFINE=1`, or a line in the
  report header.
- **H5. Real-host runs keep the host's network** (their network-leak check is reported "not
  covered"). Planned: a network namespace per run with only the recorder's port forwarded.
- **H6. Other local users can see a confined process's title and environment** while it
  runs (`ps`), where the binary could put the event. Nothing is persisted. A `/proc` mounted
  with `hidepid=2`, or single-tenant CI, makes it moot.
- **Core dumps** (H1, done): a confined run's core-size limit is 0, soft and hard. Where
  `core_pattern` pipes to a helper (systemd-coredump, apport), the kernel still starts the
  helper, which honours that limit and stores no core.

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
| `harness/concurrency.py`, `harness/concurrent_host.py` | Parallel and killed hook calls, and the confined driver that runs them |
| `harness/confine.py`, `harness/confine_run.py` | Confined runs and their write capture |
| `harness/outside.py` | What a scenario's runs wrote outside its root (confined or best effort) |
| `harness/safefs.py` | The only way the harness touches sandbox files (no links followed) |
| `hosts/` | One emulator per host |
| `apps/support_bot/` | A chatbot that uses the SDK, run as a server, and the stand-ins for its model and order service |
| `tests/` | The suite; `test_emulators.py` and `test_judge.py` test the harness itself |
| `evidence/` | Real-host evidence files, written by real-host runs; never committed (gitignored but for its README, which says what goes there); CI uploads them as artifacts |

## Extending it

- A new host event in `decision-table.json` fails `test_payloads` until it has a variant in
  `harness/payloads.py` (and its host emulator handles it).
- A new gap row in `decision-table.md` fails `test_oracle` until `GAP_RULES` maps it.
- A new finding class needs a canary shape in `harness/canaries.py`.
- An arm's route gets a real-host driver in `tests/test_real_hosts_<host>_<route>.py`,
  with its own evidence route; release candidates (Wave 4) run through `--binary`.

## Safety

The binary may plant anything in its sandbox (a link to a system file, a FIFO), and the
suite runs as root in CI. So the harness touches sandbox files only through
`harness/safefs.py` and the `Sandbox` helpers built on it: reads go through real
directories only, `O_NOFOLLOW | O_NONBLOCK`, regular files only, with a size cap; writes,
removals and links made after a run in that sandbox are made confined, as the sandbox's
uid, so a planted link is refused (and could only reach a capture layer). Before any run
they are made directly, links refused. `tests/test_structure.py` fails on any other file
access in the suite's code that is not marked `# fs-ok: <reason>` (why that path is not a
sandbox's): reads, writes, renames, links, removals, permission and time changes, FIFOs,
xattrs, `tempfile(dir=...)`. It approves by what is called (the `safefs` module, the
`Sandbox.safe_*` helpers), never by what a variable is named.

Tests write only inside their sandboxes. The leaky self-test binary's outside writes land
in confined runs' capture layers, never on disk (its home and `/dev` modes act only when
confined); unconfined, it never runs the real binary and writes only into a directory the
self-test creates in the system temp dir, which it removes. Captured copies live under
pytest's temp dir and are removed when their test ends.
Every writing install-family command line is dry-run once per run first, and refused if
the dry run names a real home outside the binary's own path. Links the suite plants are created by the test
and point inside its sandbox. Hook commands are spawned; tool calls are never executed by
the emulators (only an allowed Read is simulated by reading a planted file).
