# GuardTrellis for Cursor

This preview checks the events Cursor sends to the local GuardTrellis binary.
Installed delivery is unverified. Treat file reads as exposed even when the hook
returns a denial. See [the limitations](#what-is-not-protected) before setup.

This folder holds a Cursor plugin with three commands and its logo, a marketplace
manifest, managed hooks, the `.cursorignore` list and these docs. Every hook calls
`guardtrellis hook cursor --protocol 1 --event <event>` with `failClosed: true`.
Cursor determines whether a denial takes effect.

## Install

**1. Install the binary** with a verified route from [install/README.md](../../install/README.md).
On macOS and Linux, the install script puts it at
`${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`, a path that stays the
same across upgrades. Never pipe a download into a shell.

**2. Choose one route.** Both run the same hooks; never both (see "One route" below).

| Route | How | Use it when |
| --- | --- | --- |
| Plugin | The `guardtrellis-cursor` plugin from the GuardTrellis marketplace | macOS or Linux, binary installed with the install script's default location |
| Installed hooks | `guardtrellis install cursor` | Windows, Homebrew, a custom prefix, a per-scope `--policy`, or a repository that should also get the `.cursorignore` list |

**Plugin.** Its marketplace manifest is [`.cursor-plugin/marketplace.json`](.cursor-plugin/marketplace.json)
and the plugin is [`plugin/`](plugin/). Install it from Cursor's marketplace once it is
listed there, or for local development copy `plugin/` to
`~/.cursor/plugins/local/guardtrellis-cursor/`. Its
hooks call the binary at the stable path above as the shell expands it for you, so the
plugin names no user or machine path. A missing binary can interrupt supported actions.
Cursor runs hook commands through PowerShell on Windows, where that path does not expand, so
on Windows use installed hooks. Restart Cursor after installing or removing the plugin.

**Installed hooks.** `guardtrellis install cursor` writes GuardTrellis's entries into
`~/.cursor/hooks.json`; `--scope project` writes the repository's `.cursor/hooks.json` and
adds GuardTrellis's list of sensitive files to `.cursorignore`, between marker lines.
The list asks Cursor to exclude those files. Other tools may still open them. Each
entry calls the binary by its absolute path. Install changes nothing else in either file,
and `--dry-run` shows the change first. `--policy NAME` picks the policy (`agent-default`,
`secrets`, `privacy`, or `audit`, which never blocks). `--scope project` writes your binary's
absolute path, under your home folder, into the repository's `.cursor/hooks.json`, a file
teams usually commit: do not commit it; use the plugin to set up a whole team.

With the plugin, you can still add the `.cursorignore` list to a repository by hand: it is
[`templates/cursorignore`](templates/cursorignore), byte for byte the block install writes, so
a later `guardtrellis install cursor --scope project` replaces it in place.

### One route

The plugin and `guardtrellis install cursor` must not both be active: every event would be
checked twice. `guardtrellis install cursor` refuses while the plugin is installed
(`~/.cursor/plugins/`), and `guardtrellis doctor` warns when both run, naming both, with the
command that keeps one. Doctor and install recognise the plugin by its manifest, and count it
only when its hooks are exactly the ones this arm ships, failing closed. The earlier
guardtrellis-cursor preview, whose one prompt hook only warns and blocks nothing, is not a
route: doctor says so and fails, and install goes ahead with a note; remove the preview. The plugin's `/guardtrellis-setup` says the same, and
`/guardtrellis-health` runs the check.

## What is protected

These are the requested hook decisions. Installed enforcement requires a separate trial.

| Event | What GuardTrellis does (`agent-default`) |
| --- | --- |
| A prompt you submit (`beforeSubmitPrompt`) | Requests a block when the prompt carries a secret |
| A direct `Read` (`preToolUse`) | Requests denial before opening a sensitive path such as `.env`. Only the path is checked |
| A file read (`beforeReadFile`, `beforeTabFileRead`), with its content | Requests denial when content carries a secret. Cursor may still read the file |
| A shell command (`beforeShellExecution`) or MCP call (`beforeMCPExecution`) | Requests denial when the arguments carry a secret, or when a command would print a sensitive file; warns on weaker evidence |
| MCP output (`postToolUse` for MCP tools) | Requests a mask over secrets; asks Cursor to replace the whole output when it cannot mask |
| Other tools' output (`postToolUse`) | Cannot mask: tells the model the finding codes |
| Shell output (`afterShellExecution`) | Logged only |

The policy decides each action ([docs/spec/decision-table.md](../../docs/spec/decision-table.md));
`privacy` also blocks and masks personal data, `secrets` ignores it, `audit` only warns.
Warnings go to Cursor's message to you. A block names finding codes and counts, never the
matched text. When GuardTrellis cannot check, it blocks under every policy but `audit`.

## What is not protected

From the decision table's "What the table leaves unprotected", for Cursor and all hosts:

| Gap | Because |
| --- | --- |
| Shell and other non-MCP tool output is not redacted; the model is told the finding codes (`additional_context`) | Only MCP output can be replaced |
| A secret in a failed tool's error text reaches the model | `postToolUseFailure` cannot change the error |
| Content-only denials can fail and attachments and Tab may bypass the early path check | Only `Read` reaches the `preToolUse` path check. Cursor can ignore `beforeReadFile` denials |
| An agent can edit hook config with Cursor's own edit tool | No protocol-1 hook runs before it; `guardtrellis doctor` detects the change |
| In a git repository, a GuardTrellis host config can be reverted by a branch or commit switch, `merge`, `pull`, `rebase`, `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`/`pop`/`branch`, a discarding command after the change was staged, or by aliases, hooks, filters and programs set in a git config file, through `GIT_CONFIG_*` or with `-c` settings beyond the aliases and program settings it reads, or by an `ext::`/`fd::` transport; an untracked one can be removed by `git clean` or `git stash -u` when its ignore rules cannot be read. git run under another name, through an interpreter, or by a shell reading stdin is not followed. | Self-protection is best effort and precision first; `guardtrellis doctor` detects the change |
| A sensitive file's contents can still be shown by a script or interpreter that opens it, a search of a whole folder, a copy under another name, or a command that loads it and then prints variables (`source .env; env`). Recognised secrets in the output are judged as tool output | The path checks read a call's command and arguments, not what a program opens |
| Text inside images is not scanned | Image pixel data is passed through unread (no OCR) |

Also:

- The plugin route has no `.cursorignore` list unless you add it (above).
- Keep the list even with the early check. An ordinary file can contain a secret. The
  early path check cannot see its content or cover every way Cursor can read it.
  `audit` records the finding and permits the read. A relative path in a multi-root
  workspace is ambiguous and is denied under blocking policies.
- Self-protection covers shell and MCP calls only, and is best effort there: commands that
  would change GuardTrellis's hook files, or delete or edit its plugin's folder or a folder
  holding it (`rm -rf ~/.cursor/plugins`), are denied, but a path built at run time can get
  through, and Cursor's own edit tool is not checked (gap table). `guardtrellis doctor`
  detects installed entries changed or removed since install.

## Doctor

```sh
guardtrellis doctor --host cursor
```

Read-only; one line per check, each `warn` with its fix; exit 1 when any warns. It checks the
binary, which route runs the hooks (plugin or installed, never both), whether installed
entries were edited or call another binary, the policy they run (a warning for `audit`), and,
for a project install, that the `.cursorignore` list is still there. With the plugin,
`/guardtrellis-health` runs it for you.

## Upgrade

- **Binary:** re-run the install script for the new version. The stable path does not
  change. For an older installation missing `preToolUse`, run `guardtrellis upgrade cursor`
  for the installed scope or update the plugin, then check the hooks with doctor.
- **Installed hooks after the binary moved:** `guardtrellis upgrade cursor` rewrites them
  for the running binary and keeps their policy; doctor says when it is needed.
- **Plugin:** update it from Cursor's plugin settings when a new version is published (its
  version is GuardTrellis's `VERSION`).

## Uninstall

- **Plugin:** remove it in Cursor's plugin settings and restart Cursor.
- **Installed hooks:** `guardtrellis uninstall cursor [--scope user|project|managed]`
  removes exactly what install wrote, the `.cursorignore` block included, and leaves each
  file byte-identical to before.
- **Binary:** last, as [install/README.md](../../install/README.md) describes. While hooks
  still call a missing binary, they can interrupt supported actions.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Every prompt and tool call is blocked | The hooks cannot run the binary (not installed at the stable path, or Windows with the plugin). Run `guardtrellis doctor --host cursor`; install the binary, or switch to installed hooks |
| `install` says a GuardTrellis plugin is already active | One route per host: remove the plugin first, or keep it and skip `install` |
| doctor: "two routes run GuardTrellis's hooks" | Keep one: remove the plugin, or `guardtrellis uninstall cursor --scope <scope>` |
| doctor: "cursor plugin: the GuardTrellis plugin in ... is not a working route" | A guardtrellis-cursor plugin whose hooks are not this arm's (the earlier advisory preview, which warns and blocks nothing, or an edited copy): remove it, then install the current plugin or run `guardtrellis install cursor` |
| doctor: "edited after install" | Something changed GuardTrellis's entries, possibly the agent with Cursor's edit tool: `guardtrellis install cursor --scope <scope>` restores them; find out who changed the file |
| A secret in a shell command's output reached the model | Only MCP output can be replaced (gap table); the model was told the finding codes |
| A denied file was read anyway | Cursor's `beforeReadFile` deny bug: add the `.cursorignore` list |

For support, share only versions, finding codes, counts and the failed step. Omit local
paths, full doctor output, prompts, file contents and tool output.

## Organisation rollout

Install the binary on each machine at a system path, for example with the macOS package
(`/usr/local/guardtrellis/bin/guardtrellis`) or on Linux
`sudo sh install.sh --prefix /usr/local/guardtrellis`, then deploy
[`managed/hooks.json`](managed/hooks.json) as Cursor's enterprise hooks:
`/Library/Application Support/Cursor/hooks.json` (macOS) or `/etc/cursor/hooks.json` (Linux),
owned by root and writable by no one else. Its commands are exactly what
`sudo guardtrellis install cursor --scope managed` writes for
`/usr/local/guardtrellis/bin/guardtrellis`; running that command on each machine instead also
records an install receipt. On Windows run `guardtrellis install cursor --scope managed` as an
administrator (`C:\ProgramData\Cursor\hooks.json`). Enterprise hooks run before team, project
and user hooks, and a deny from any of them wins.

Do not also install the plugin or run `guardtrellis install cursor` for users on machines
that get the managed file. The policy can be fixed for everyone in GuardTrellis's managed
config (`/Library/Application Support/GuardTrellis/config.toml` or
`/etc/guardtrellis/config.toml`).

## Privacy

The plugin and the hooks send nothing anywhere: every check runs in the GuardTrellis binary
on your machine. GuardTrellis's local audit log records finding codes and counts, never
matched text. Cursor and your model provider receive what Cursor sends them under their own
terms.

## Files and provenance

| Path | What | Made by |
| --- | --- | --- |
| `.cursor-plugin/marketplace.json` | The marketplace (plugin `guardtrellis-cursor`, source `./plugin`) | Adapted from guardtrellis-cursor; version is `VERSION` |
| `plugin/.cursor-plugin/plugin.json` | Plugin manifest | Adapted from guardtrellis-cursor; version is `VERSION` |
| `plugin/hooks/hooks.json` | The hooks: install's entries, calling the binary's stable path | Generated by `tests/arms/gt_arms.py` |
| `plugin/commands/*.md` | `/guardtrellis-setup`, `/guardtrellis-health`, `/guardtrellis-remove` | Rewritten from guardtrellis-cursor's commands of the same names |
| `plugin/assets/logo.svg`, `assets/publisher-logo.svg`, `plugin/LICENSE` | Logo, publisher logo and licence | guardtrellis-cursor, byte-identical |
| `plugin/NOTICE` | The notice | guardtrellis-cursor's text unchanged, then an addendum: how this plugin differs, and which files were modified |
| `managed/hooks.json` | Enterprise hooks for `/usr/local/guardtrellis/bin/guardtrellis` | Generated by `tests/arms/gt_arms.py` |
| `templates/cursorignore` | The sensitive-file block `install cursor --scope project` writes | Generated by `tests/arms/gt_arms.py` |

This arm starts from guardtrellis-cursor (Apache-2.0, by Sahil Mathur) at commit
`bed25dbaaf2296ed2ca71884d1c50257168e333c`; [docs/provenance.md](../../docs/provenance.md)
lists what was kept, adapted and left out.
