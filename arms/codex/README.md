# GuardTrellis for Codex

GuardTrellis checks what Codex sends to the model and what its tools return, on this
machine, with the GuardTrellis binary. Codex has no public plugin store, so the route is
`guardtrellis install codex`, which writes Codex's own `hooks.json`; organisations deploy a
`requirements.toml` instead. This folder holds no detection code: only the managed snippet
and these docs. Every hook calls `guardtrellis hook codex --protocol 1 --event <Event>`.

Requires Codex 0.173 or later: from that version a hook that fails (a crash, a timeout, a
missing binary) blocks the action instead of letting it through (`onFailure: "block"`, which
install writes on every entry). Older Codex ignores the setting; doctor warns.

## Install

**1. Install the binary** with a verified route from [install/README.md](../../install/README.md).
The install script puts it at a path that stays the same across upgrades, which matters
for Codex (see "Trust" below). Never pipe a download into a shell.

**2. Write the hooks:**

```sh
guardtrellis install codex                  # ~/.codex/hooks.json
guardtrellis install codex --scope project  # .codex/hooks.json in this repository
```

Install adds three entries (`UserPromptSubmit`, and `PreToolUse` and `PostToolUse` for every
tool; 30 s timeout; `onFailure: "block"`), each calling the binary by its absolute path, and
changes nothing else in the file; `--dry-run` shows the change first. `--policy NAME` picks the policy
(`agent-default`, `secrets`, `privacy`, or `audit`, which never blocks). Use one scope: install
refuses a second one, and doctor warns about duplicates. Codex loads project hooks only from
trusted project layers. Install writes `~/.codex` whatever `CODEX_HOME` says: if you set
`CODEX_HOME`, Codex reads its user hooks from there instead, so use `--scope project`
(doctor warns). `--scope project` writes your binary's absolute path, under your home folder,
into the repository's `.codex/hooks.json`, a file teams usually commit: do not commit it.

**3. Trust the hooks.** Codex skips a hook until you have reviewed and trusted it, so until
then nothing is checked. In the Codex CLI run `/hooks`, review GuardTrellis's three hooks and
trust them; in the Codex app use "Review hooks" or Settings > Hooks. Codex records trust
against each hook's hash, so a changed hook needs trusting again. GuardTrellis keeps the
command the same across upgrades of a binary at the same path, so upgrading the binary
never asks for trust again; only moving it does. Hooks deployed through `requirements.toml`
or `/etc/codex/hooks.json` are managed: Codex trusts them by policy, with no review. For
automation that vets hooks some other way, `codex exec --dangerously-bypass-hook-trust` runs
them without stored trust for that one run.

Codex runs hooks unless `[features] hooks = false` is set in `config.toml`.

## What is protected

| Event | What GuardTrellis does (`agent-default`) |
| --- | --- |
| A prompt you submit (`UserPromptSubmit`) | Blocks a prompt carrying a secret; warns on weaker evidence and personal data |
| A local image read (`PreToolUse` on `view_image`) | Denies sensitive paths before the read and checks the arguments. Pixels are never scanned |
| A tool call (`PreToolUse`: shell commands, `apply_patch`, MCP and other local tools) | Denies a call whose arguments carry a secret, and a shell command that would print a sensitive file |
| A successful tool result sent through `PostToolUse` | Codex can replace the result with the reason for blocking it. GuardTrellis supplies the result with detected values masked. |
| A failed tool's error | Codex has no corresponding failure hook. A local MCP tool's original error reached the model in the CLI trial. Keep private information out of error messages. |

The pinned CLI exposed `view_image` as its direct local file reader. On a trusted
installation, `guardtrellis` checks paths such as `.azure/control.png` before the
read. Attachments and other clients are outside this result. A shell command that would
print a sensitive file, such as `cat .env`, is denied. Other commands and their output go
through the tool checks with the limits below.
The policy decides each action ([docs/spec/decision-table.md](../../docs/spec/decision-table.md));
`privacy` also blocks and masks personal data, `secrets` ignores it, `audit` only warns. A
block names finding codes and counts, never the matched text. When GuardTrellis cannot
check, it blocks under every policy but `audit`.

## What is not protected

From the decision table's "What the table leaves unprotected", for Codex and all hosts:

| Gap | Because |
| --- | --- |
| Hosted tools, direct MCP app calls and `write_stdin` input to a running command bypass the tool checks. Early output may reach the model before the command ends | The hooks see the command start and finish. The native file check covers `view_image` paths only |
| In a git repository, a GuardTrellis host config can be reverted by a branch or commit switch, `merge`, `pull`, `rebase`, `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`/`pop`/`branch`, a discarding command after the change was staged, or by aliases, hooks, filters and programs set in a git config file, through `GIT_CONFIG_*` or with `-c` settings beyond the aliases and program settings it reads, or by an `ext::`/`fd::` transport; an untracked one can be removed by `git clean` or `git stash -u` when its ignore rules cannot be read. git run under another name, through an interpreter, or by a shell reading stdin is not followed. | Self-protection is best effort and precision first; `guardtrellis doctor` detects the change |
| A sensitive file's contents can still be shown by a script or interpreter that opens it, a search of a whole folder, a copy under another name, or a command that loads it and then prints variables (`source .env; env`). Recognised secrets in the output are judged as tool output | The path checks read a call's command and arguments, not what a program opens |
| Text inside images is not scanned | Image pixel data is passed through unread (no OCR) |

Also, from the host's capabilities:

- **Before Codex 0.173, a hook that fails lets the action through.** When the binary is
  missing, crashes or times out, older Codex proceeds; 0.173 and later block, as the entries
  ask (`onFailure: "block"`). Doctor warns below 0.173 and checks that the binary the hooks
  call exists. Hooks written before GuardTrellis added the setting need `guardtrellis upgrade
  codex` (and trusting them again).
- **Untrusted hooks do not run.** Until you trust them (or they are managed), nothing is
  checked, and GuardTrellis cannot read Codex's trust state.
- **A tool's output is checked after it ran.** Blocking `PostToolUse` replaces what the
  model sees; the command's own effects have happened.
- Codex documents that some specialised tool paths can opt out of the hook path, and that
  tool hooks are a guardrail, not a complete enforcement boundary. `PreModelRequest`, which
  could see the whole request to the model, is not used yet (protocol 1).
- Self-protection is best effort: commands that would change GuardTrellis's hook entries
  are denied, but a path built at run time can get through. `guardtrellis doctor` detects
  entries changed or removed since install.

## Doctor

```sh
guardtrellis doctor --host codex
```

Read-only; one line per check, each `warn` with its fix; exit 1 when any warns. It checks
the binary, Codex's version (0.173 or later), whether the hooks are installed once, whether
`CODEX_HOME` moves the user hooks away from where install wrote them, whether they were edited
or call another binary (and that it exists), and the policy they run (a warning for
`audit`). Its `codex trust` line is a reminder, not a check: Codex keeps trust to itself, so
look in `/hooks`.

## Upgrade

- **Binary:** re-run the install script for the new version. The stable path does not
  change, so the hooks, and Codex's trust in them, stay as they are.
- **After the binary moved** (a new prefix, a different install route), or to add
  `onFailure` to hooks an older GuardTrellis wrote: `guardtrellis upgrade codex` rewrites
  the hooks for the running binary, keeping their policy. The hooks changed, so trust them
  again in `/hooks`.

## Uninstall

```sh
guardtrellis uninstall codex [--scope user|project|managed]
```

It removes exactly what install wrote and leaves `hooks.json` byte-identical to before (or
removes the file when install created it). Remove the binary last, as
[install/README.md](../../install/README.md) describes. For `requirements.toml`, remove the
GuardTrellis tables from it.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Nothing is blocked | The hooks are not trusted yet (`/hooks`), hooks are off (`[features] hooks = false`), `CODEX_HOME` points away from `~/.codex` (doctor warns), Codex is older than 0.173 and the binary is missing, or the policy is `audit` |
| Every prompt and tool call is blocked | The hooks cannot run the binary (Codex 0.173+ then blocks): run `guardtrellis doctor --host codex` and install the binary |
| Codex asks to trust GuardTrellis's hooks again | The command changed: the binary moved (`guardtrellis upgrade codex`), or someone edited the hook (doctor says which) |
| `install` says GuardTrellis is installed in another scope | One scope per host: `guardtrellis uninstall codex --scope <scope>` first, or `guardtrellis upgrade codex` |
| A web search result carried a secret | Hosted tools are not gated (gap table) |

Support requests: include doctor's output (codes and counts, never matched text), never
prompts, file contents or tool output.

## Organisation rollout

Install the binary on each machine at a system path, for example with the macOS package
(`/usr/local/guardtrellis/bin/guardtrellis`) or on Linux
`sudo sh install.sh --prefix /usr/local/guardtrellis`, then deploy the hooks as managed,
which Codex trusts by policy:

- **`requirements.toml`.** [`managed/requirements.toml`](managed/requirements.toml) holds
  `[features] hooks = true` (hooks run even where a user turned them off) and GuardTrellis's
  hooks under `[hooks]`, each entry exactly what `guardtrellis install codex --scope
  managed` writes for `/usr/local/guardtrellis/bin/guardtrellis` (`onFailure = "block"`
  included: require Codex 0.173 or later on managed machines). Deliver it as
  `/etc/codex/requirements.toml` (macOS, Linux), `%ProgramData%\OpenAI\Codex\requirements.toml`
  (Windows, with the binary's Windows path in each command), or through MDM as
  `com.openai.codex:requirements_toml_base64`, merged into the requirements you already
  deploy. Uncomment `allow_managed_hooks_only = true` to ignore user, project and plugin
  hooks.
- **`/etc/codex/hooks.json`** (macOS, Linux): `sudo guardtrellis install codex --scope
  managed` writes it, owned by root, and records an install receipt. Codex skips the file if
  it is moved or removed, so keep it writable by root only (doctor checks).

Do not combine the two, and do not also run `guardtrellis install codex` for users on
machines that get them: doctor and install see only `hooks.json` files, not hooks in
`requirements.toml`. The policy can be fixed for everyone in GuardTrellis's managed config
(`/Library/Application Support/GuardTrellis/config.toml` or `/etc/guardtrellis/config.toml`).

## Files

| Path | What | Made by |
| --- | --- | --- |
| `managed/requirements.toml` | Managed hooks for `/usr/local/guardtrellis/bin/guardtrellis` | Generated by `tests/arms/gt_arms.py` |

`tests/arms/` checks that the snippet's hooks are byte for byte what the SDK writes and that
they pass the published Codex hooks schema.
