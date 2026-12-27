# GuardTrellis for GitHub Copilot (CLI and cloud agent)

GuardTrellis checks Copilot's tool calls and what its tools return, with the GuardTrellis
binary, on your machine (Copilot CLI) or in the cloud agent's runner. Copilot loads hooks
from JSON files: `~/.copilot/hooks/` for the CLI, and the repository's `.github/hooks/` for
the CLI and the cloud agent. This folder holds no detection code: only two templates for a
repository and these docs. Every hook calls
`guardtrellis hook copilot --protocol 1 --event <event>`.

VS Code's agent mode is not covered here: see the VS Code arm.

## Install

**1. Install the binary** with a verified route from [install/README.md](../../install/README.md).
On macOS and Linux, the install script puts it at
`${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`, and on Windows at
`%LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe`; both stay the same across
upgrades. Never pipe a download into a shell.

**2. Write the hooks**, for you or for a repository:

| Scope | Command | Writes |
| --- | --- | --- |
| You, every repository (CLI) | `guardtrellis install copilot` | `~/.copilot/hooks/guardtrellis.json`, calling the binary by its absolute path |
| A repository (CLI collaborators and the cloud agent) | `guardtrellis install copilot --scope project --portable` | `.github/hooks/guardtrellis.json`, the same as [`templates/.github/hooks/guardtrellis.json`](templates/.github/hooks/guardtrellis.json) |

The repository file is shared, so `--portable` makes it name no user or machine path: each
command runs the binary's default stable path as the shell expands it for whoever runs the
hook (`bash` on macOS and Linux, `powershell` on Windows), and refuses to run where that
location would not be absolute (a relative `XDG_DATA_HOME` or `HOME`, an unset
`LOCALAPPDATA`), so it never runs a binary from inside the repository. Everyone who works in the
repository with Copilot CLI then needs the binary installed at the default location, and
the cloud agent needs the setup steps below. Copilot CLI loads a repository's hooks once you
trust the folder. Commit the file. Without `--portable`, the
project file would hold your own home path; do not commit that. Use one scope per machine:
install refuses a second one.

Install writes only its own file, `guardtrellis.json`, and refuses to overwrite one it did
not write; `--dry-run` shows it first, and `--policy NAME` picks the policy (`agent-default`,
`secrets`, `privacy`, or `audit`, which never blocks). If you set `COPILOT_HOME`, the CLI reads
user hooks from `$COPILOT_HOME/hooks/`, which install does not follow yet: use the
repository file (doctor warns).

**3. Cloud agent.** The cloud agent clones the repository, loads `.github/hooks/*.json`
(its `bash` commands) and runs `.github/workflows/copilot-setup-steps.yml` from the default
branch before it starts. Commit
[`templates/.github/workflows/copilot-setup-steps.yml`](templates/.github/workflows/copilot-setup-steps.yml)
there, with its three pins (version, the SHA-256 of `install.sh` and of `SHA256SUMS`) from one
GuardTrellis release: a release publishes this file with them filled in
(`packaging/render.py`); in the template they are empty and the steps refuse to run, so fill
them from the release page. The steps download the install script and `SHA256SUMS`, check
both against the pins and the script's release attestation, take this runner's archive hash
from the pinned `SHA256SUMS` and make the script install exactly that archive
(`--archive-sha256`; the script also checks its own pinned `SHA256SUMS` and the archive's
attestation), and check that the binary answers at the path the hooks call. Every step runs
in bash with `pipefail`, and nothing is piped into a shell. If a step fails, the agent starts without the binary, and Copilot then
denies every tool call.

## What is protected

| Event | What GuardTrellis does (`agent-default`) |
| --- | --- |
| A tool call (`preToolUse`) | Denies a call whose arguments carry a secret, and a file view, search or shell command that would show a secret store (`.env`, private keys, cloud credential files); the cloud agent treats any ask as a deny |
| A tool's output (`postToolUse`) | Masks secrets before the model sees the output (`modifiedResult`); replaces the whole output when it cannot mask |
| A prompt you submit (`userPromptTransformed`) | Replaces a prompt carrying a secret with a notice before the model sees it, and asks the agent to tell you. Your screen and Copilot's own session files still hold what you typed |

The policy decides each action ([docs/spec/decision-table.md](../../docs/spec/decision-table.md));
`privacy` also blocks and masks personal data, `secrets` ignores it, `audit` only warns. A
deny names finding codes and counts, never the matched text. When GuardTrellis cannot check,
it denies under every policy but `audit`.

Copilot itself lets a prompt, a tool call or a result through when a hook hangs, and a prompt
or a result when it crashes. So the command install writes answers for the hook: when
`guardtrellis` is missing, crashes or takes longer than 25 seconds, the prompt is replaced
with a notice, the tool call is denied and the output is withheld, each naming `guardtrellis
doctor --host copilot`. A hook installed with `--policy audit` has no such guard, since
`audit` never blocks.

## What is not protected

From the decision table's "What the table leaves unprotected", for Copilot and all hosts:

| Gap | Because |
| --- | --- |
| A secret in a failed tool's error text reaches the model | `postToolUseFailure` can only add guidance |
| A machine that stops the shell that runs the hook, or stalls for 30 seconds, lets the prompt, tool call or tool output through | Copilot lets everything through when a hook times out. The installed command answers for a hook that crashes, hangs or cannot start, but not for its own shell. On Windows this is tested in PowerShell, not in Copilot itself |
| Output of a command still running after 30 seconds, or of a command or agent in the background, reaches the model unchecked when it finishes | Copilot reads it into the conversation by itself and runs no hook |
| In a git repository, a GuardTrellis host config can be reverted by a branch or commit switch, `merge`, `pull`, `rebase`, `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`/`pop`/`branch`, a discarding command after the change was staged, or by aliases, hooks, filters and programs set in a git config file, through `GIT_CONFIG_*` or with `-c` settings beyond the aliases and program settings it reads, or by an `ext::`/`fd::` transport; an untracked one can be removed by `git clean` or `git stash -u` when its ignore rules cannot be read. git run under another name, through an interpreter, or by a shell reading stdin is not followed. | Self-protection is best effort and precision first; `guardtrellis doctor` detects the change |
| A sensitive file's contents can still be shown by a script or interpreter that opens it, a search of a whole folder, a copy under another name, or a command that loads it and then prints variables (`source .env; env`). Recognised secrets in the output are judged as tool output | The path checks read a call's command and arguments, not what a program opens |
| Text inside images is not scanned | Image pixel data is passed through unread (no OCR) |

Also, from the host's capabilities:

- **The repository file needs the binary at the default location** for everyone who uses
  it. Where it is missing, every prompt is replaced with a notice, every tool call is denied
  and all tool output is withheld until it is installed.
- `disableAllHooks`, Copilot's switch that turns hooks off (honoured by the CLI and the cloud
  agent), turns GuardTrellis's off too; policy-deployed hooks keep running.
- Self-protection is best effort: commands that would change GuardTrellis's hook file are
  denied, but a path built at run time can get through. `guardtrellis doctor` detects a
  file changed or removed since install.

## Doctor

```sh
guardtrellis doctor --host copilot
```

Read-only; one line per check, each `warn` with its fix; exit 1 when any warns. It checks the
binary, whether the hooks are installed once, whether `COPILOT_HOME` moves the user hooks away
from where install wrote them, whether they were edited, which binary they
call (for the portable repository file: the default stable path, for you) and that it
exists, and the policy they run (a warning for `audit`).

## Upgrade

- **Binary:** re-run the install script for the new version. The stable path does not
  change, so neither hook file changes.
- **After the binary moved:** `guardtrellis upgrade copilot` rewrites `~/.copilot/hooks/`
  for the running binary, keeping the policy; a portable repository file stays portable.
- **Cloud agent:** take the new release's `copilot-setup-steps.yml`, or update its three
  pins together.

## Uninstall

```sh
guardtrellis uninstall copilot [--scope user|project]
```

It removes `guardtrellis.json`, the file install wrote, and nothing else. For the cloud
agent, also delete GuardTrellis's steps from `copilot-setup-steps.yml`. Remove the binary
last, as [install/README.md](../../install/README.md) describes.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Every prompt is replaced, every tool call denied, and the notice says the hook did not run or did not finish | The hooks cannot run the binary: install it at the default location (repository file), or run doctor. In the cloud agent, read the setup steps' log |
| The setup steps fail at "Refuse to run unpinned" | Fill the three pins from one release, or use that release's copy of the file |
| The setup steps fail the SHA-256 or attestation check | The download is not the pinned release's: do not work around it; re-pin from the release page |
| A secret in a prompt was not stopped | Copilot CLI is older than 1.0.115 (`guardtrellis doctor` warns), the hooks were written before 0.3.0rc1 (`guardtrellis upgrade copilot`), or the policy is `audit` |
| The agent answers that your prompt was blocked | GuardTrellis replaced a prompt that carried a secret: remove the value and send it again |
| `install` refuses to overwrite `guardtrellis.json` | The file is not GuardTrellis's: move it, then install |

Support requests: include doctor's output (codes and counts, never matched text), never
prompts, file contents or tool output.

## Organisation rollout

- **Repositories:** commit the two templates to each repository (or to the template your
  organisation creates repositories from). They name no user or machine path, so one copy
  serves every collaborator and the cloud agent.
- **Machines:** install the binary with your device management at the default per-user
  location, or run `guardtrellis install copilot` for each user. Copilot CLI also reads
  policy-managed hook files (`/etc/github-copilot/policy.d/` on macOS and Linux), which
  `guardtrellis install copilot --scope managed` does not write yet: it refuses the managed
  scope for Copilot.

The policy can be fixed for everyone in GuardTrellis's managed config
(`/Library/Application Support/GuardTrellis/config.toml` or `/etc/guardtrellis/config.toml`).

## Files

| Path | What | Made by |
| --- | --- | --- |
| `templates/.github/hooks/guardtrellis.json` | The repository's hooks, portable: what `guardtrellis install copilot --scope project --portable` writes | Generated by `tests/arms/gt_arms.py` |
| `templates/.github/workflows/copilot-setup-steps.yml` | Installs and checks the binary for the cloud agent; pins marked `# @rendered`, filled in the release's copy | Hand-written; checked by actionlint; `packaging/render.py` pins it |

`tests/arms/` checks that the hooks file is byte for byte what the SDK writes, that it names
no user path, and the setup steps' pins and checks.
