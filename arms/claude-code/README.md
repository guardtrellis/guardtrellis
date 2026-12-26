# GuardTrellis for Claude Code

The GuardTrellis binary checks selected Claude Code prompts, tool arguments and results
locally. A warning permits delivery. Failed-tool errors can reach the model. See
[the limitations](#what-is-not-protected) before setup.

This folder holds a plugin with three commands, a marketplace manifest, managed settings
and these docs. Every hook calls `guardtrellis hook claude-code --protocol 1 --event <Event>`.

Requires Claude Code 2.1.295 or later: from that version a hook that fails (a crash, a
timeout, a missing binary) blocks the action instead of letting it through (`onFailure`).
The exception is `PostToolUseFailure` (`onFailure: "continue"`): the tool has already failed
and its error text can only be warned about, so there is nothing for a failed hook to block.

## Install

**1. Install the binary** with a verified route from [install/README.md](../../install/README.md).
On macOS and Linux, the install script puts it at
`${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`, a path that stays the
same across upgrades. Never pipe a download into a shell.

**2. Choose one route.** Both run the same hooks; never both (see "One route" below).

| Route | How | Use it when |
| --- | --- | --- |
| Plugin | The `guardtrellis` plugin from the GuardTrellis marketplace | macOS or Linux, binary installed with the install script's default location |
| Installed hooks | `guardtrellis install claude-code` | Windows, Homebrew, a custom prefix, a per-scope `--policy`, or a project-only install |

**Plugin.** Choose one marketplace source. The [repository listing](../../.claude-plugin/marketplace.json)
and the [local listing](.claude-plugin/marketplace.json) point to the same [plugin](plugin/)
under the same name. Install the verified binary first. The marketplace does not install it.

For a local checkout, keep using the arm directory. The checkout root also works on a
revision containing the repository listing.

```sh
claude plugin marketplace add /path/to/guardtrellis/arms/claude-code
claude plugin install guardtrellis@guardtrellis
```

After a verified release includes the repository listing, use its exact tag in place of
`vX.Y.Z` in the [GitHub marketplace command](https://code.claude.com/docs/en/plugins/install).

```sh
claude plugin marketplace add guardtrellis/guardtrellis#vX.Y.Z
claude plugin install guardtrellis@guardtrellis
```

Teams and organisations can declare the marketplace in settings instead
(`extraKnownMarketplaces`, see "Organisation rollout"); `claude plugin install` does not
add a declared marketplace by itself (Claude Code 2.1.335), so on a single machine use
`claude plugin marketplace add`.

The plugin's hooks call the binary at the stable path above, as the shell expands it for
you. The plugin names no user or machine path. The hooks require an absolute path for
`XDG_DATA_HOME` or `HOME`. Install the binary before enabling the plugin. In the
[Claude Code 2.1.335 Linux trial](../../tests/arms/evidence/claude-code-plugin-route.json),
a missing binary blocked the test prompt and Bash call. Other tool types were
untested in that failure case.

On Windows, use installed hooks. The plugin looks for a Unix path, while the Windows
install lives under `%LOCALAPPDATA%`.

**Installed hooks.** `guardtrellis install claude-code` writes GuardTrellis's entries into
`~/.claude/settings.json` (`--scope project`: the repository's `.claude/settings.json`;
`--scope managed`: see "Organisation rollout"), each calling the binary by its absolute path.
It changes nothing else in the file, and `--dry-run` shows the change first. `--policy NAME`
picks the policy (`agent-default`, `secrets`, `privacy`, or `audit`, which never blocks).
`--scope project` writes your binary's absolute path, under your home folder, into the
repository's `.claude/settings.json`, a file teams usually commit: do not commit it. To set up
a whole team, use the plugin, which names no path.

### One route

The plugin and `guardtrellis install claude-code` must not both be active: every event would
be checked twice. `guardtrellis install claude-code` refuses while the plugin runs, and
`guardtrellis doctor` warns when both run, naming both, with the command that keeps one. The
plugin's `/guardtrellis:setup` says the same, and `/guardtrellis:doctor` runs the check.

Doctor and install count the plugin as the route only when it really runs: it is
GuardTrellis's (its manifest), its hooks are exactly the ones this arm ships (failing closed),
it is installed for you or this project, the `enabledPlugins` setting that wins (managed,
`managed-settings.json` then `managed-settings.d/*.json`; then the project's
`settings.local.json`, then its `settings.json`, then your `~/.claude/settings.json`) is
`true` (with no entry in any of them, Claude Code runs none of its hooks), no settings file
sets `disableAllHooks`, and managed settings do not set `allowManagedHooksOnly`. Otherwise
doctor says why and fails (a plugin that was disabled, or that no settings file enables,
included), and install goes ahead with a note.

## What is protected

| Event | What GuardTrellis does (`agent-default`) |
| --- | --- |
| A prompt you submit (`UserPromptSubmit`) | Blocks a prompt carrying a secret, or naming with `@` a secret store or a file that holds a secret; warns on weaker evidence and personal data |
| A file read (`PreToolUse` on `Read`) | Denies reading a secret store by its path (`.env`, private keys, cloud credential files) |
| A Bash command or MCP call (`PreToolUse`) | Denies a call whose arguments carry a secret, and a command that would print a secret store (`cat .env`) |
| Other tool calls (`PreToolUse`: WebFetch and the rest) | Requests the same denial, and denies a `Grep` that would show lines of a secret store. Not yet tested on a real client |
| A tool's output (`PostToolUse`, file reads included) | Masks secrets before the model sees the output; replaces the whole output when it cannot mask |
| A failed tool's error text (`PostToolUseFailure`) | Warns only (see below) |

The policy decides each action ([docs/spec/decision-table.md](../../docs/spec/decision-table.md));
`privacy` also blocks and masks personal data, `secrets` ignores it, `audit` only warns. A
block names finding codes and counts, never the matched text. When GuardTrellis cannot
check (a bad event, an internal error, its time budget), it blocks under every policy but
`audit`.

## What is not protected

From the decision table's "What the table leaves unprotected", for Claude Code and all hosts:

| Gap | Because |
| --- | --- |
| A secret in a failed tool's error text reaches the model, with a warning | `PostToolUseFailure` can only add context |
| File content is judged after it is read, not before | `PreToolUse` on Read carries only the path |
| What the client adds to a prompt by itself is not checked, apart from files named with `@`: the output of a custom command's `!` lines, MCP resources and memory files such as `CLAUDE.md` | No hook GuardTrellis uses is given that text |
| A replacement that does not match a built-in tool's output shape is ignored | Claude Code validates `updatedToolOutput` against the tool's schema |
| In a git repository, a GuardTrellis host config can be reverted by a branch or commit switch, `merge`, `pull`, `rebase`, `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`/`pop`/`branch`, a discarding command after the change was staged, or by aliases, hooks, filters and programs set in a git config file, through `GIT_CONFIG_*` or with `-c` settings beyond the aliases and program settings it reads, or by an `ext::`/`fd::` transport; an untracked one can be removed by `git clean` or `git stash -u` when its ignore rules cannot be read. git run under another name, through an interpreter, or by a shell reading stdin is not followed. | Self-protection is best effort and precision first; `guardtrellis doctor` detects the change |
| A sensitive file's contents can still be shown by a script or interpreter that opens it, a search of a whole folder, a copy under another name, or a command that loads it and then prints variables (`source .env; env`). Recognised secrets in the output are judged as tool output | The path checks read a call's command and arguments, not what a program opens |
| Text inside images is not scanned | Image pixel data is passed through unread (no OCR) |

Also:

- Replacement coverage depends on each built-in's response format. The local tests
  cover selected formats. New or changed formats can expose the original result.
- Before Claude Code 2.1.295, a hook that fails lets the action through (`onFailure` needs
  2.1.295; doctor warns).
- `disableAllHooks: true` in any settings file turns every hook off, GuardTrellis's
  included (doctor warns). `claude --bare` skips hooks defined in settings and by installed
  plugins; the hooks of plugins your organisation's managed settings enable are unaffected.
- When a prompt is blocked, Claude Code's block message shows the original prompt to you
  (not to the model), so it can appear in your terminal or a CI log.
- Self-protection is best effort: commands and file edits that would change GuardTrellis's
  hook entries or settings, or disable, uninstall, edit or delete its plugin or a folder
  holding it, or its marketplace's manifest when you added the marketplace from a folder
  (`claude plugin disable|uninstall guardtrellis@guardtrellis` included, also behind
  wrappers, inside `sh -c` or through `xargs`), are denied, but a command built at run time
  can get through. `guardtrellis doctor` detects entries changed or
  removed since install, and a plugin that no longer runs.

## Doctor

```sh
guardtrellis doctor --host claude-code
```

Read-only; one line per check, each `warn` with its fix; exit 1 when any warns. It checks the
binary and its attestation, Claude Code's version, which route runs the hooks (plugin or
installed, never both), whether installed entries were edited or call another binary, the
policy they run (a warning for `audit`), and settings that switch hooks off. With the plugin,
`/guardtrellis:doctor` runs it for you.

## Upgrade

- **Binary:** re-run the install script for the new version. The stable path does not
  change, so neither route needs anything else.
- **Installed hooks after the binary moved** (a new prefix, Homebrew to the script):
  `guardtrellis upgrade claude-code` rewrites them for the running binary and keeps the
  policy they run; doctor says when it is needed.
- **Local plugin:** update your checkout and run `claude plugin update guardtrellis@guardtrellis`.
- **Plugin pinned to a GitHub tag:** updating the plugin leaves the marketplace on the same
  tag. To switch releases, close agent sessions and check `claude plugin marketplace list`.
  For your own user installation, follow the plugin removal steps below, then add the new
  verified tag and install the plugin again. Hooks are inactive during the change. Restart
  Claude Code and run [doctor](#doctor) before resuming work. For a managed installation,
  ask the administrator to update the release tag.

## Uninstall

- **Plugin:** `claude plugin uninstall guardtrellis@guardtrellis` (or `/plugin`).
  To remove the user marketplace too, first check which plugins depend on it. Removing a
  marketplace can also uninstall its plugins. If safe, run
  `claude plugin marketplace remove guardtrellis --scope user`.
- **Installed hooks:** `guardtrellis uninstall claude-code [--scope user|project|managed]`
  removes exactly what install wrote and leaves the file byte-identical to before.
- **Binary:** last, as [install/README.md](../../install/README.md) describes. While hooks
  still call a missing binary, prompts and Bash calls can be blocked.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Prompts or Bash calls stop after enabling the plugin | The hooks cannot run the binary (not installed at the stable path, or Windows with the plugin). Run `guardtrellis doctor --host claude-code`; install the binary, or switch to installed hooks |
| `install` says a GuardTrellis plugin is already active | One route per host: disable the plugin first, or keep the plugin and skip `install` |
| doctor: "claude-code plugin: the GuardTrellis plugin in ... is not a working route" | It names why: disabled, or not enabled in any settings file (`claude plugin enable guardtrellis@guardtrellis`), `disableAllHooks` (remove it), `allowManagedHooksOnly` (use managed hooks), or hooks that are not this arm's (reinstall the plugin) |
| doctor: "claude-code plugin: its hooks call ..., which is missing" | The plugin runs but the binary is not at its stable path, so prompts and Bash calls can be blocked. To recover, install the binary with the install script's default location |
| doctor: "two routes run GuardTrellis's hooks" | Keep one: disable the plugin, or `guardtrellis uninstall claude-code --scope <scope>` |
| doctor: "hooks call another binary" | The binary moved: `guardtrellis upgrade claude-code` |
| doctor: "no install receipt" for managed settings | Managed settings deployed by device management have no receipt; doctor and `upgrade` cannot tell which policy was meant. Re-deploy the snippet for upgrades instead of running `upgrade` |
| A tool's output still shows a secret | Check the gap table: failed tools' error text and images are not covered |
| Nothing is blocked | The policy is `audit` (doctor warns), hooks are off (`disableAllHooks`, `--bare`), or Claude Code is older than 2.1.295 |

For support, share only versions, finding codes, counts and the failed step. Omit local
paths, full doctor output, prompts, file contents and tool output.

## Organisation rollout

Install the binary on each machine at a system path, for example with the macOS package
(`/usr/local/guardtrellis/bin/guardtrellis`) or on Linux
`sudo sh install.sh --prefix /usr/local/guardtrellis`, then pick one:

- **Managed hooks.** Deploy [`managed/managed-settings.json`](managed/managed-settings.json)
  as Claude Code's managed settings: `/Library/Application Support/ClaudeCode/managed-settings.json`
  (macOS) or `/etc/claude-code/managed-settings.json` (Linux), owned by root and writable by
  no one else, or merge its `hooks` into the managed settings you already deploy. Its
  commands are exactly what `sudo guardtrellis install claude-code --scope managed` writes for
  the binary at `/usr/local/guardtrellis/bin/guardtrellis`; running that command on each
  machine instead also records an install receipt. On Windows run `guardtrellis install
  claude-code --scope managed` as an administrator, which writes the binary's Windows path.
  Add `"allowManagedHooksOnly": true` if users' own hooks should not run at all.
- **Managed plugin.** Each user needs the binary at the per-user stable path, so this suits
  machines where users install it themselves. Deploy
  [`managed/managed-settings.plugin.json`](managed/managed-settings.plugin.json) in managed
  settings: it declares this marketplace, at a release's tag, and enables the plugin. Take the
  copy published with a release, whose `ref` names that release (`packaging/render.py` fills
  `v@VERSION@`); the source copy is a template. This route is untested until a release whose
  tag contains `arms/` exists. Do not combine it with `allowManagedHooksOnly`: Claude Code's
  settings schema says that setting stops plugin hooks from loading ("Prevent loading of user,
  project, and plugin hooks. Only allows managed hooks and SDK hooks"), and doctor then does
  not count the plugin. `claude --bare` leaves the hooks of plugins managed settings enable
  on (its help says so), which it does not promise for hooks defined in settings.

Do not combine the two, and do not also run `guardtrellis install claude-code` for users on
machines that get either. The policy can be fixed for everyone in GuardTrellis's managed
config (`/Library/Application Support/GuardTrellis/config.toml` or
`/etc/guardtrellis/config.toml`).

## Files

| Path | What | Made by |
| --- | --- | --- |
| [Repository marketplace](../../.claude-plugin/marketplace.json) | GitHub and managed installs use `./arms/claude-code/plugin` | Version follows `VERSION` |
| [Local marketplace](.claude-plugin/marketplace.json) | A checkout of this arm or its standalone bundle uses `./plugin` | Version follows `VERSION` |
| `plugin/.claude-plugin/plugin.json` | Plugin manifest (Claude Code 2.1.295 or later, reaches no network host) | Hand-written; version is `VERSION` |
| [Directory icon](plugin/assets/icon.png) | The [plugin manifest](https://code.claude.com/docs/en/plugins/manifest-reference#directory-listing-fields) points to this local PNG | Unchanged [SDK logo](../../sdk/docs/assets/guardtrellis-logo.png) bundled with the plugin |
| `plugin/hooks/hooks.json` | The hooks: install's entries, calling the binary's stable path | Generated by `tests/arms/gt_arms.py` |
| `plugin/commands/*.md` | `/guardtrellis:setup`, `/guardtrellis:doctor`, `/guardtrellis:remove` | Hand-written |
| `managed/managed-settings.json` | Managed hooks for `/usr/local/guardtrellis/bin/guardtrellis` | Generated by `tests/arms/gt_arms.py` |
| `managed/managed-settings.plugin.json` | Managed plugin: this marketplace at the release's tag, enabled | Template; `packaging/render.py` fills the tag |

`tests/arms/` checks that the generated files are byte for byte what the SDK writes, that
the manifests pass the published schemas, and that nothing here names a user's path.

**Before publishing.** Check both listings with `claude plugin validate --strict` from
their respective roots. Verify the tagged install in a fresh profile. Confirm that each
expected event runs its hook once. Keep the local listing and icon in the standalone bundle.
The directory icon belongs in the plugin manifest. Directory submission is a separate step.
