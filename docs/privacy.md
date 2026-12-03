# Privacy

## GuardTrellis sends nothing anywhere

GuardTrellis sends nothing anywhere. The SDK and the `guardtrellis` command check text on
your machine and make no network connections: no telemetry, no analytics, no crash reports,
no update checks. Nothing you check, and nothing about what was found, leaves your machine
through GuardTrellis.

### How this is checked

Two tests in `sdk/tests/test_privacy.py` check it on every build:

- **A source scan** parses every SDK source file. It fails on:
  - imports of network, process and native-code modules (`socket`, `_socket`, `ssl`,
    `urllib`, `http.client`, `requests`, `httpx`, `ftplib`, `smtplib`, `wsgiref`,
    `logging.handlers`, `logging.config`, `multiprocessing`, `subprocess`,
    `_posixsubprocess`, `_winapi`, `posix`, `nt`, `ctypes` and others), also when vendored
    inside another package;
  - connection calls (`create_connection`, `getaddrinfo`, `urlopen` and the like);
  - process starts: `os.system`, `os.popen`, `os.fork`, the `os.exec` and `os.spawn`
    families, `asyncio.create_subprocess_exec` and `_shell`, and `ProcessPoolExecutor`;
  - every dynamic import (`importlib.import_module`, also imported under another name,
    `__import__`, `importlib.util` loaders, `pkgutil.resolve_name`), and `exec`, `eval` and
    `compile`;
  - those names, and the modules above, when written as strings and looked up through
    `getattr` or `sys.modules`.

  The allowed uses are listed in the test with their reasons. On Windows, the configuration
  loader uses `ctypes` to ask the operating system for known-folder paths and for a managed
  config file's owner and permissions, so a file an ordinary user planted cannot loosen
  policy. `guardtrellis self-install`, which the VS Code extension runs to place its
  bundled binary at the stable path, starts the copy it made once (`version --json`) to
  check it, and on Windows uses `ctypes` and `_winapi` to create and retarget a directory
  junction, as install.ps1 does. None of these makes a network call.
- **A run-time test** runs, under Python's audit hooks, the engine on every host event and
  policy, the audit log, the JSON check, the editor protocol, the `check` command, and the
  library's `Guard` and `ToolGuard`, both synchronous and asynchronous. It fails if any of
  them opens a network socket, resolves a name, loads a native library, forks or starts a
  process. (The asynchronous calls' own local socket pair, which asyncio makes inside the
  process, is not a network socket and is allowed.)

What they cannot show:

- The source scan reads code without running it. Code written to evade it gets past: an
  attribute or module name computed at run time (`getattr(os, "sys" + "tem")`), a lookup
  through `vars()`, `globals()` or `__dict__`, or code hidden in data.
- Neither test reads the SDK's dependencies (`jsonschema` and `referencing`) or compiled
  code. The run-time test sees what those do only on the paths it runs.
- The run-time test sees only the paths it runs, in its own process: not what a forked
  child would do.

JSON Schema checks are set up never to fetch remote references, and the run-time test
tries one.

Outside GuardTrellis, the network is still involved:

- Installing or upgrading GuardTrellis downloads it from PyPI (or wherever you install it
  from), which sees an ordinary download request.
- Your agent host (Claude Code, Codex, GitHub Copilot, Cursor) and its model provider receive
  whatever GuardTrellis lets through, under their own terms and settings, including their
  own telemetry. GuardTrellis does not change those.

## What GuardTrellis stores on your machine

The audit log, the install receipts, the fingerprint salt, and the installed program itself;
nothing else. None of
them holds the text GuardTrellis checked. One line is added to the audit log for each event a
hook checks, so you can see what GuardTrellis did.

| File | What it is |
| --- | --- |
| `audit.jsonl` | The current log |
| `audit.jsonl.1` to `audit.jsonl.5` | Older logs, `.1` the newest; the oldest is deleted when the log rotates |
| `audit.jsonl.lock` | An empty file that lets hook processes rotate the log one at a time |

`guardtrellis install` also adds its hook entries (the path of the `guardtrellis` command and
its arguments) to the host's own hook config file, and `guardtrellis uninstall` removes
exactly those entries. For each config file it edits, install keeps a small receipt so that
`uninstall`, `upgrade` and `doctor` know what it wrote: whether the file existed, the
containers and folders install created, the policy given with `--policy` and a digest of the
entries. Receipts are named by a hash of the config file's path and kept in an `installs`
folder beside the audit log's (`~/.local/state/guardtrellis/installs/`, or under
`$XDG_STATE_HOME`; on Windows `%LOCALAPPDATA%\GuardTrellis\installs`).

Allowlist fingerprints in config files are HMAC-SHA256 values keyed by a per-install salt:
32 random bytes in `fingerprint-salt`, created on first use in your config folder
(`~/.config/guardtrellis/`; on Windows `%APPDATA%\GuardTrellis\`), readable only by you.
It holds no value from your text; it only makes a fingerprint made on one machine match
nothing on another.

The install scripts (`install/install.sh`, `install/install.ps1`) and `guardtrellis
self-install` (used by the VS Code extension) put the program in
`~/.local/share/guardtrellis` (or `$XDG_DATA_HOME/guardtrellis`; on Windows
`%LOCALAPPDATA%\Programs\GuardTrellis`): one folder per version, each with an
`install-receipt.json` (version, source, SHA-256 of the program's build manifest, the stable
path), a stable `bin/guardtrellis` that points at the current version, and an empty
`.self-install.lock` that lets one install run at a time.

### Where

| System | Location |
| --- | --- |
| Linux and other Unix | `~/.local/state/guardtrellis/audit.jsonl`, or `$XDG_STATE_HOME/guardtrellis/audit.jsonl` when `XDG_STATE_HOME` is set |
| macOS | `~/Library/Logs/GuardTrellis/audit.jsonl` |
| Windows | `%LOCALAPPDATA%\GuardTrellis\logs\audit.jsonl` |

On Linux and macOS the folder is private to you (mode 0700) and the files are readable only by
you (mode 0600). GuardTrellis tightens its own folder and files if they were looser, refuses a
folder another user owns, and never writes through a symlink. The log lives only in a
folder that is yours and that no one else can write to: a program that names its own log
file in an existing folder keeps that folder's permissions (GuardTrellis never changes them),
and a folder that group or others can write to, `/tmp` included, is refused, because another
user could create the log's file names there first. `guardtrellis doctor` says why it
refused (`loose_directory`, `not_owner`, `symlink` and so on).
On Windows the folder sits in your own profile and has its permissions. The log is not
encrypted: anyone who can read your user account's files (an administrator, a backup) can
read it.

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
| `codes` | Each finding code and how many of the listed findings have it, such as `secret_github_classic: 1`. A decision lists at most 256 findings; `over_cap: 1` means there were more. `unknown_code` counts codes GuardTrellis does not know; `audit_truncated` counts listed findings left off a line that would pass 4 KB |
| `duration_ms` | How long the check took, in milliseconds (-1 when unknown) |
| `outcome` | How the check ended (below) |

`outcome` is one of `ok`, `scan_error` (the check could not finish, so GuardTrellis failed
closed, or under `audit` warned), `timeout` (ran out of time: failed closed, or under `audit` warned), `error`, `bad_event` (the event could not be
read), `too_large`, `unknown_host`, `unknown_event`, `unknown_policy`,
`unsupported_protocol` or `interrupted`. An event that was too large, not valid JSON or
nested too deeply also has its code in `codes` (`event_too_large`, `event_invalid_json`,
`event_too_deep`).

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

If the log cannot be written (a full disk, a read-only folder, a symlink, or on Windows a
lock another process held too long), GuardTrellis goes on enforcing exactly as before, skips
that record, and prints one line to stderr that names only the kind of failure.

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
