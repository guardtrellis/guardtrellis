# Privacy

## GuardTrellis sends nothing anywhere

GuardTrellis sends nothing anywhere. The SDK and the `guardtrellis` command check text on
your machine and make no network connections: no telemetry, no analytics, no crash reports,
no update checks. Nothing you check, and nothing about what was found, leaves your machine
through GuardTrellis.

This is enforced, not just intended. `sdk/tests/test_privacy.py` fails the build when SDK
source uses a network API (`socket`, `urllib`, `http.client`, `requests`, `httpx` and the
like) outside an explicit allowlist, and that allowlist is empty. JSON Schema checks are set
up never to fetch remote references.

Outside GuardTrellis, the network is still involved:

- Installing or upgrading GuardTrellis downloads it from PyPI (or wherever you install it
  from), which sees an ordinary download request.
- Your agent host (Claude Code, Codex, GitHub Copilot, Cursor) and its model provider receive
  whatever GuardTrellis lets through, under their own terms and settings, including their
  own telemetry. GuardTrellis does not change those.

## What GuardTrellis stores on your machine

The audit log, and nothing else. One line is added for each event a hook checks, so you can
see what GuardTrellis did.

| File | What it is |
| --- | --- |
| `audit.jsonl` | The current log |
| `audit.jsonl.1` to `audit.jsonl.5` | Older logs, `.1` the newest; the oldest is deleted when the log rotates |
| `audit.jsonl.lock` | An empty file that lets hook processes rotate the log one at a time |

`guardtrellis install` also adds its hook entries (the path of the `guardtrellis` command and
its arguments) to the host's own hook config file, and `guardtrellis uninstall` removes
exactly those entries.

### Where

| System | Location |
| --- | --- |
| Linux and other Unix | `~/.local/state/guardtrellis/audit.jsonl`, or `$XDG_STATE_HOME/guardtrellis/audit.jsonl` when `XDG_STATE_HOME` is set |
| macOS | `~/Library/Logs/GuardTrellis/audit.jsonl` |
| Windows | `%LOCALAPPDATA%\GuardTrellis\logs\audit.jsonl` |

On Linux and macOS the folder is private to you (mode 0700) and the files are readable only by
you (mode 0600); GuardTrellis tightens them if they were looser, refuses a folder another user
owns, and never writes through a symlink. On Windows the folder sits in your own profile and
has its permissions. The log is not encrypted: anyone who can read your user account's files
(an administrator, a backup) can read it.

### What a record holds

One JSON object per line, for example:

```json
{"schema":1,"time":"2026-12-02T14:30:00.123Z","sdk_version":"0.3.0","host":"claude-code","event":"PreToolUse","kind":"tool_args","policy":"agent-default","action":"block","codes":{"secret_github_classic":1},"duration_ms":4.2,"outcome":"ok"}
```

| Field | What it is |
| --- | --- |
| `schema` | The record format's version, 1 |
| `time` | When, in UTC, to the millisecond |
| `sdk_version` | The GuardTrellis version |
| `host` | The agent host: `claude-code`, `codex`, `copilot` or `cursor` (not your computer's name) |
| `event` | The host's event, such as `PreToolUse` |
| `kind` | The kind of event: `prompt`, `file_read_pre`, `file_read_content`, `tool_args`, `tool_output` or `tool_error` |
| `policy` | The policy applied, such as `agent-default` |
| `action` | What GuardTrellis did: `allow`, `log`, `warn`, `redact` or `block` |
| `codes` | Each finding code and how many times it was found, such as `secret_github_classic: 1`. `unknown_code` counts codes GuardTrellis does not know; `audit_truncated` counts findings left off a line that would pass 4 KB |
| `duration_ms` | How long the check took, in milliseconds (-1 when unknown) |
| `outcome` | How the check ended (below) |

`outcome` is one of `ok`, `scan_error` (the check could not finish, so GuardTrellis failed
closed), `timeout`, `error`, `bad_event` (the event could not be read), `too_large`,
`unknown_host`, `unknown_event`, `unknown_policy`, `unsupported_protocol` or `interrupted`.

A record never holds the text that was checked, what matched or where it was (positions or
lengths), file paths, prompts, tool arguments, tool output, command lines, user or machine
names, or session ids, and there is no id that links records. Every value comes from a fixed
list; anything else is written as `unknown`. The log does still show that something was
found and when, for example that a GitHub token was blocked at 14:30 on a given day.

### How big it gets

The log is rotated when it reaches 5 MB, and five older files are kept, so it stays near
30 MB at most. Programs that call the SDK can change both numbers.

### Turning it off

The log is on by default. A program that calls the SDK turns it off by passing
`enabled=False` to `guardtrellis.audit.record`; the GuardTrellis configuration file will
offer the same switch.

If the log cannot be written (a full disk, a read-only folder, a symlink), GuardTrellis goes
on enforcing exactly as before and prints one line to stderr that names only the kind of
failure.

### Deleting it

You can delete the log at any time; nothing depends on it. GuardTrellis starts a new one at
the next event unless the log is turned off. Uninstalling GuardTrellis does not delete it.

- Linux and other Unix: `rm -rf ~/.local/state/guardtrellis` (or
  `rm -rf "$XDG_STATE_HOME/guardtrellis"` when `XDG_STATE_HOME` is set)
- macOS: `rm -rf ~/Library/Logs/GuardTrellis`
- Windows (PowerShell): `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\GuardTrellis\logs"`

## For maintainers

Anything new that GuardTrellis writes to disk, or any network use, must be listed on this page
in the same change. `sdk/tests/test_privacy.py` checks this page against the audit log's
fields, outcomes and locations.
