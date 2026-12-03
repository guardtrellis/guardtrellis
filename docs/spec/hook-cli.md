# The `guardtrellis` command: the arms' single door

Every arm reaches the SDK through this command and nothing else. WS1.3 implements it; the
contract tests in `sdk/tests/contracts/` hold it to this page.

## `guardtrellis hook <host> --protocol 1 [--policy NAME]`

Called by an agent host's hook config, once per event.

- `<host>`: `claude-code`, `codex`, `copilot` or `cursor`.
- **Input:** one JSON event on stdin, exactly as the host sends it (shapes in
  `docs/spec/hosts/<host>.schema.json`). The event name comes from the payload
  (`hook_event_name`), or from `--event NAME` for hosts whose camelCase payloads omit it.
- **Events it cannot scan.** An event GuardTrellis cannot scan is a `scan_error` with its own
  code, decided by the policy like any scan error. An event over 16 MiB is not read
  (`event_too_large`). One that is not valid JSON (`event_invalid_json`), or nests objects and
  arrays more than 200 levels deep with the event itself counting as one (`event_too_deep`),
  is not parsed. JSON that is not an event the host's hooks take (a field missing or of the
  wrong type, or an event name contradicting `--event`) is `event_bad_shape`, and an event the
  hooks do not handle is `event_unknown`. Every policy but `audit` fails closed as below.
  Under `audit` the hook answers the host's warning for the event named by the payload or
  `--event`, or its plain allow where the event cannot warn or none is known, and exits 0.
  Nothing of an unread event is parsed to decide it, and the code goes to stderr and the
  audit log. JSON text inside a string is text, scanned as such. For an event whose payload
  was not read, the project config is taken from the directory the host started the hook in.
- **Deadline and internal errors.** Policy and config are read before the internal deadline is
  armed, so the deadline's answer needs no I/O. Under `audit` the deadline answers the host's
  warning, or its plain allow, and exits 0; the code `deadline_exceeded` goes to stderr and the
  audit log. An internal error is a scan error with the code `internal_error`. Every policy
  but `audit` fails closed at the deadline or on an internal error; `audit` warns and exits 0.
- **Invisible characters.** When the only findings in a window are invisible characters, they
  are removed exactly; `mask_limit_exceeded` never applies to them.
- **Output:** one JSON object on stdout in the host's own response format, and nothing
  else on stdout. Diagnostics go to stderr and never contain matched text.
- **Decision:** from `decision-table.json` for the host event, the policy and the findings.
- **Exit codes:** 0 whenever a JSON decision was written, whatever the decision. When the
  command cannot produce a decision at all (unreadable stdin, unknown host, unsupported
  protocol) it writes the host's block or deny response if the event kind allows one, and
  exits 2, so hosts that act on exit codes also block. Exception: when that answer replaces
  tool output (`updatedToolOutput`, `modifiedResult`, `updated_mcp_tool_output`, Codex's
  post-tool block) for an event named by its payload or `--event`, it exits 0, because hosts
  apply stdout only on exit 0. `install` always passes `--event`.
- **Policy:** `--policy` overrides the configured policy for this call; default `agent-default`.
- **Protocol:** `--protocol 1` is required. A binary that does not speak the requested
  protocol cannot decide (see Exit codes), under every policy including `audit`, and says,
  on stderr and wherever the answer has room, which protocol it speaks; that a GuardTrellis
  version speaking the requested protocol must be installed; and that
  `guardtrellis install <host>` rewrites the hook for the running version.
- **Reasons:** a deny or block reason names finding codes and counts, never matched text,
  lengths or positions.
- **Self-protection is best effort.** Commands that would change GuardTrellis's own hook
  entries or binary are denied, but shell commands cannot be fully parsed, so a path built at
  run time, or a script written with a file tool and then run, can get through. `guardtrellis doctor` detects GuardTrellis entries changed or
  removed since install.
- **Latency budget:** p95 round trip for a 10 KB event within `gates/thresholds.toml`
  (`[latency]`): 150 ms on Linux and macOS, 300 ms on Windows.

## `guardtrellis check [--protocol 1]`

The editor protocol. Without `--protocol`, the 0.2.1 behaviour (one file or stdin, a stage,
a policy, text or JSON output) is unchanged. With `--protocol 1`, it reads one request and
writes one response as defined in `protocol-v1.schema.json`.

Each request is decided as the hooks decide: the engine, with the effective config for the
working directory (managed floors, allowlist, inline suppressions) and the engine's scan
budget. A draft (stage `input`) is judged like tool output (`tool_output`): the text is
masked before it leaves the editor (secrets under every blocking policy, personal details
under `privacy`; `audit` only warns). Any other stage is a `file_read_content`. An
automatic check (`automatic: true`, the editor checking an open file unasked) is always a
`file_read_content`, decided like an agent's event, so inline suppression markers never
hide its findings. The request's profile names the policy: `privacy`, `secrets` and `audit`
as named, and `json` and `tool` are `secrets` plus their validation, whose codes block. A
`redact` decision returns the engine's masked text. The text is checked whole up to
1,000,000 characters (a request is at most 3,000,000 bytes); past that, the rest is a
`scan_budget_exceeded` finding and the answer is `block` (`warn` under `audit`), never
`allow`. The VS Code extension runs `check` in the document's workspace folder in trusted
workspaces, so the project's config applies too.

## `guardtrellis install <host> [--scope user|project|managed] [--policy NAME] [--dry-run] [--portable]`

Writes the host's hook config so it calls this binary by its absolute path (desktop apps do
not inherit the shell's PATH). It only adds or replaces entries it owns, marked with a
`guardtrellis` identifier, and refuses to overwrite anything else. `--dry-run` prints the
change. `uninstall` removes exactly what `install` wrote, leaving the config byte-identical
to before. One install route per host: when a GuardTrellis plugin for that host is already
active, `install` says so and stops.

Every GuardTrellis entry is written in its canonical form from `install`'s own arguments
(binary, host, event, `--policy`). Nothing is copied from existing entries, so an edited entry
is replaced and never spreads. The same arguments, with the binary at the same path, leave the
file byte-identical. `--policy` applies to every entry and is recorded in the install
receipt. `upgrade` keeps the policy the entries run only when every entry is as install wrote
it and agrees with the receipt. Otherwise, or without a receipt, it refuses and names
`install --policy NAME`.

`--portable` (only `install copilot --scope project`): the shared `.github/hooks` file runs
delivery's stable path as each shell expands it (`$XDG_DATA_HOME/guardtrellis/bin/guardtrellis`,
or `$HOME/.local/share/...` without it; `$env:LOCALAPPDATA\Programs\GuardTrellis\current\guardtrellis.exe`
in PowerShell), so it names no user or machine path. Each command first exits 2 (a failed
hook, which Copilot treats as a denial where it can) when that location would not be
absolute: a relative `XDG_DATA_HOME`, a relative or unset `HOME`, or an unset or relative
`LOCALAPPDATA`, so it never runs a binary inside the repository or at a drive root. Every
collaborator, and the cloud agent, needs GuardTrellis installed at that default location by
install.sh, install.ps1 or the VS Code extension; Homebrew, the macOS pkg, Scoop and winget
install elsewhere, and their users' tool calls are denied. Portable entries are canonical
too: `upgrade` keeps them portable, and `doctor` checks the path they lead to for the user
running it, or says why the command refuses to run.

A standalone binary names its stable path in hooks when the install receipt next to it
records one that leads to it (`install.sh`, `install.ps1`, `self-install`), never the
versioned copy behind it, so a later switch of the stable path leaves the hook file, and
its receipt digest, unchanged.

## `guardtrellis upgrade [<host>...] [--dry-run]` and `guardtrellis uninstall <host> [--scope ...]`

`upgrade` re-installs every scope where GuardTrellis is installed so its entries call the
running binary, keeping the policy those entries run (see `install`); it refuses, before
writing anything, when any scope's entries and receipt disagree. Run it after the binary
moves (a new version at a new path); `doctor` says when. `uninstall` removes exactly what
`install` wrote, leaving the config byte-identical to before.

## `guardtrellis self-install --manifest-sha256 HEX [--prefix DIR] [--json] [--dry-run | --check]`

For arms that ship the standalone binary inside a versioned folder (the VS Code extension).
The running binary checks every file of its one-folder build against the build manifest
(`guardtrellis-manifest.json`, written by the build next to the executable) and the manifest
against `--manifest-sha256`; copies the build into delivery's layout
(`<prefix>/versions/<version>.<random>/` with `install-receipt.json`, which records the
manifest's SHA-256), checks the copy the same way, and switches the stable path once:
`<prefix>/bin/guardtrellis`, or `<prefix>\current\guardtrellis.exe` through a junction on
Windows. The default prefix is install.sh's and install.ps1's.

- The whole run holds an exclusive lock, `<prefix>/.self-install.lock`, and decides only
  under it; a run that waits longer than 60 s gives up (exit 1).
- It manages the stable path only when the stable path is empty or points at a copy it made:
  a CLI the user installed another way is left as it is (`foreign`).
- The same version and manifest already in place is left unchanged; a newer installed
  version is kept (PEP 440 order).
- The switch happens only if the stable path still points where it did when the run decided.
  Afterwards, of the copies it made, it keeps the new one and the previous version, never
  the one the stable path points at now or a copy another installer made; removal failures
  do not fail the install.
- Anything under the prefix that is not in the layout's own form is refused, never replaced.

`--dry-run` checks the build and prints what would happen (`would-install`, `unchanged`,
`kept`, `foreign`), writing nothing; `--check` only checks the build (`intact`). Prints the
stable path (or with `--json` an object: `status`, `stable_path`, `version` at the stable
path afterwards, `bundled_version`, `previous_version`). Exit 0 done, 1 refused, 2 usage, 3
I/O error.

`doctor` checks every file of the running build against its manifest (the `files` line), and
`doctor --verify-attestation` checks the manifest's attestation.

## `guardtrellis doctor [--host HOST] [--json]`

Read-only checks, one line each with a fix: binary path, version, protocol and attestation;
each host's version against the minimum it needs (Claude Code 2.1.295 for `onFailure`);
whether hooks are installed, trusted (Codex) and not duplicated; whether hook config was
edited after install; and the policy each scope's entries run, warning when it is `audit`
(nothing is blocked), when the install receipt is missing, or when the entries and the
receipt disagree. A fix that reinstalls names the scope, and the `--policy` install recorded
only when the entries run it; otherwise `--policy NAME`. Exit 0 when every check passes, 1
when any warns.

## `guardtrellis version --json`

```json
{
  "version": "0.3.0",
  "protocols": [1],
  "hosts": ["claude-code", "codex", "copilot", "cursor"],
  "policies": ["agent-default", "secrets", "privacy", "audit"],
  "build": { "frozen": true, "python": "3.12.8", "platform": "darwin-arm64" }
}
```

Arms call this on start-up and refuse to run against a binary whose `protocols` does not
contain theirs, with a message that names the fix.
