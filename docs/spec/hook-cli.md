# The `guardtrellis` command: the arms' single door

Every arm reaches the SDK through this command and nothing else. WS1.3 implements it; the
contract tests in `sdk/tests/contracts/` hold it to this page.

## `guardtrellis hook <host> --protocol 1 [--policy NAME]`

Called by an agent host's hook config, once per event.

- `<host>`: `claude-code`, `codex`, `copilot` or `cursor`.
- **Input:** one JSON event on stdin, exactly as the host sends it (shapes in
  `docs/spec/hosts/<host>.schema.json`). The event name comes from the payload
  (`hook_event_name`), or from `--event NAME` for hosts whose camelCase payloads omit it.
  Events larger than 16 MiB are not read; that is a `scan_error`.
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
  protocol answers as for a scan error and says which binary version to install.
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

## `guardtrellis install <host> [--scope user|project|managed] [--dry-run]`

Writes the host's hook config so it calls this binary by its absolute path (desktop apps do
not inherit the shell's PATH). It only adds or replaces entries it owns, marked with a
`guardtrellis` identifier, and refuses to overwrite anything else. `--dry-run` prints the
change. `uninstall` removes exactly what `install` wrote, leaving the config byte-identical
to before. One install route per host: when a GuardTrellis plugin for that host is already
active, `install` says so and stops.

## `guardtrellis doctor [--host HOST] [--json]`

Read-only checks, one line each with a fix: binary path, version, protocol and attestation;
each host's version against the minimum it needs (Claude Code 2.1.295 for `onFailure`);
whether hooks are installed, trusted (Codex) and not duplicated; whether hook config was
edited after install. Exit 0 when every check passes, 1 when any warns.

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
