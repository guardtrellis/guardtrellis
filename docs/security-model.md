# Security model

For anyone deciding whether to trust GuardTrellis: what it protects, what it does not, what
it assumes, and how it fails. The tables of what it protects, what it does not protect and
what happens when a hook cannot run, and the quoted passages, are copied from the specs in
[spec/](spec/); `tests/platform/test_security_model.py` fails when one differs from its
source, is missing, or appears twice. It also holds the policy actions, the scan error
codes, the latency budget, the deadline, the event limits, the encoded-text budget, the
glibc floor and the minimum host versions in the text to the decision table and the code.
The rest, such as the host settings that switch hooks off (from the host and arm docs) and
the other known limits, is reviewed, not tested.

**In short.** GuardTrellis checks, on your machine, the text an AI coding agent's host hands
to its hooks: prompts, file reads, tool arguments and tool output. It blocks, masks or warns
about secrets and personal data as a policy says and, where the host lets a hook block,
blocks when it cannot check. It is not a sandbox. It sees only what the host passes to a
hook, a host setting can switch hooks off, and it does not stop an agent that runs commands
from doing what your user account can do.

## What it protects

Each hook event starts the `guardtrellis` binary, which decides from the policy and the
[decision table](spec/decision-table.md). The default policy, `agent-default`, blocks
secrets in prompts, file reads and tool arguments and masks them in tool output and error
text. It warns on weaker evidence (such as JWTs and keyword-anchored assignments) going out
and masks it coming back, and warns on personal data in prompts. `privacy` also blocks
personal data in prompts, file reads and tool arguments and masks it in tool output and
error text. `audit` never blocks.

What each host lets a hook see and do is in [host capabilities](spec/host-capabilities.md).
What that means for each channel:

| Channel | Claude Code | Codex | Copilot | Cursor |
| --- | --- | --- | --- | --- |
| Prompt | Block | Block | Replace the whole prompt with a notice (1.0.115+) | Block |
| File read | Redact after reading; deny sensitive paths before, in commands and searches too; block a prompt whose `@` file is sensitive or holds a secret | Deny sensitive `view_image` paths and commands that print a sensitive file. Other shell reads are tool calls | Redact after the tool runs; deny sensitive paths before, in commands and searches too | Deny sensitive `Read` paths and commands that print a sensitive file early. Content denials can fail |
| Tool arguments | Deny | Deny (Bash, `apply_patch`, MCP) | Deny | Deny (shell, MCP) |
| Tool output | Redact, or replace the whole output | Block with a redacted reason | Redact, or replace the whole output | Redact or replace MCP output; other tools' output (shell included) is not protected, and the finding codes go in `additional_context` |
| Tool error text | Not protected (warn only) | Not hooked | Not protected | Not protected |
| Hook failure | Blocks with `onFailure` (2.1.295+) | Blocks with `onFailure` (0.173+) | Crash denies a tool call; a timeout, or a crash on a prompt or result, proceeds | Blocks with `failClosed` |

Codex's native file-read result is **path-only**. On the tested CLI, `view_image`
was the only direct local file reader offered. The check does not cover pixels,
user-supplied attachments or another client's file tools. Shell and MCP reads count
as tool calls and keep the limits below.

On every host, a shell command that would print a sensitive file (`cat .env`,
`grep KEY .env`, `base64 < id_rsa`) is denied as a direct read of it is, and so is a search
inside one where the host has a search tool. That includes a command run in a container or on
another machine (`docker exec`, `ssh`). Commands that only name or use the file still
run: `ls`, `test -f .env`, `source .env`, `--env-file .env`, `cp .env.example .env`,
`git add`. On Claude Code, a file named in a prompt with `@` is checked before the prompt
is sent.

On Claude Code and Cursor, GuardTrellis can also run as a marketplace plugin instead of
installed hooks: one route per host, so `guardtrellis install` stops while the plugin runs.
Both routes run the same hooks; the managed files the arms ship (below) are a third.

Claude Code checks the shape of replacements. The
[output trial](../tools/capture/README.md#claude-code-output-check) covered every built-in
tool Claude Code 2.1.335 offers, in a terminal and with `-p`. A tool or a response format added by another version can
still return the original output. A replaced result does not undo a tool's actions.

The VS Code extension checks open files and lists findings in the Problems panel (it blocks
nothing there), masks drafts you prepare before you copy them, and sets up Copilot's hooks.
It does not see chat, completions or other extensions ([its README](../arms/vscode/README.md)).

What GuardTrellis recognises is listed in the SDK's
[detector catalogue](../sdk/docs/detector_catalogue.md), with its
[limitations](../sdk/docs/limitations.md): known secret formats, personal data such as
e-mail addresses, phone and card numbers, sensitive file paths, and invisible control
characters.

## What it does not protect

The decision table leaves these open, because of what each host lets a hook do:

| Host | Gap | Because |
| --- | --- | --- |
| Claude Code | A secret in a failed tool's error text reaches the model, with a warning | `PostToolUseFailure` can only add context |
| Claude Code | File content is judged after it is read, not before | `PreToolUse` on Read carries only the path |
| Claude Code | What the client adds to a prompt by itself is not checked, apart from files named with `@`: the output of a custom command's `!` lines, MCP resources and memory files such as `CLAUDE.md` | No hook GuardTrellis uses is given that text |
| Claude Code | A replacement that does not match a built-in tool's output shape is ignored | Claude Code validates `updatedToolOutput` against the tool's schema |
| Codex | Hosted tools, direct MCP app calls and `write_stdin` input to a running command bypass the tool checks. Early output may reach the model before the command ends | The hooks see the command start and finish. The native file check covers `view_image` paths only |
| Copilot | A secret in a failed tool's error text reaches the model | `postToolUseFailure` can only add guidance |
| Copilot | A machine that stops the shell that runs the hook, or stalls for 30 seconds, lets the prompt, tool call or tool output through | Copilot lets everything through when a hook times out. The installed command answers for a hook that crashes, hangs or cannot start, but not for its own shell. On Windows this is tested in PowerShell, not in Copilot itself |
| Copilot | Output of a command still running after 30 seconds, or of a command or agent in the background, reaches the model unchecked when it finishes | Copilot reads it into the conversation by itself and runs no hook |
| Cursor | Shell and other non-MCP tool output is not redacted; the model is told the finding codes (`additional_context`) | Only MCP output can be replaced |
| Cursor | A secret in a failed tool's error text reaches the model | `postToolUseFailure` cannot change the error |
| Cursor | Content-only denials can fail and attachments and Tab may bypass the early path check | Only `Read` reaches the `preToolUse` path check. Cursor can ignore `beforeReadFile` denials |
| Cursor | An agent can edit hook config with Cursor's own edit tool | No protocol-1 hook runs before it; `guardtrellis doctor` detects the change |
| All hosts | In a git repository, a GuardTrellis host config can be reverted by a branch or commit switch, `merge`, `pull`, `rebase`, `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`/`pop`/`branch`, a discarding command after the change was staged, or by aliases, hooks, filters and programs set in a git config file, through `GIT_CONFIG_*` or with `-c` settings beyond the aliases and program settings it reads, or by an `ext::`/`fd::` transport; an untracked one can be removed by `git clean` or `git stash -u` when its ignore rules cannot be read. git run under another name, through an interpreter, or by a shell reading stdin is not followed. | Self-protection is best effort and precision first; `guardtrellis doctor` detects the change |
| All hosts | A sensitive file's contents can still be shown by a script or interpreter that opens it, a search of a whole folder, a copy under another name, or a command that loads it and then prints variables (`source .env; env`). Recognised secrets in the output are judged as tool output | The path checks read a call's command and arguments, not what a program opens |
| All hosts | Text inside images is not scanned | Image pixel data is passed through unread (no OCR) |

Each host can also switch hooks off or let them fail open:

- **Claude Code.** `disableAllHooks: true` in any settings file, a repository's
  `.claude/settings.json` included, turns every hook off, GuardTrellis's too, and
  `claude --bare` skips hooks from settings and plugins. A repository's settings can also
  switch the plugin route off with `enabledPlugins: {"guardtrellis@guardtrellis": false}`.
  Before 2.1.295 a hook that fails lets the action through (`onFailure` needs 2.1.295). A
  blocked prompt is shown in Claude Code's block message, and the transcript can still hold
  it.
- **Codex.** Hooks do not run until you trust them, and a changed hook needs trusting again.
  GuardTrellis's Codex entries (`guardtrellis install codex`, and the arm's managed
  `requirements.toml`) set `onFailure: "block"` on every handler, so from Codex 0.173 a
  hook that fails blocks. Before 0.173 it lets the action through, and `guardtrellis doctor`
  warns.
- **Copilot.** `disableAllHooks` turns hooks off, and every collaborator and the cloud agent
  load the hook files a repository holds under `.github/hooks/`. A prompt or post-tool hook
  that cannot run lets the prompt or the tool's output through unchecked. Before 1.0.115 a
  message sent while the agent is working skips the prompt hook, and `guardtrellis doctor`
  warns.
- **Cursor.** A hook proceeds when it fails unless it sets `failClosed: true`, which
  GuardTrellis's entries do. The early `Read` check only compares paths to sensitive
  path rules. It cannot protect an ordinary file by content, attachments, or reads
  through other tools. Keep `.cursorignore`. A failed post-tool hook lets output through.

`guardtrellis doctor` checks each host's version against the minimum GuardTrellis needs, and
whether a plugin route really runs (below).

And on every host:

- **Formats it does not know.** Detection matches known formats. A secret in a format the
  catalogue does not list, or encoded in a way the scanner does not decode, gets through.
- **Weaker evidence going out is not blocked by default.** JWTs, Google API keys and
  keyword-anchored assignments only warn under `agent-default` in prompts, file reads and
  tool arguments; a policy or config can raise them. A warning lets the text through.
  See [known limits](#limit-weak-findings).
- **Intent.** GuardTrellis does not detect prompt injection or judge what a command will
  do; it flags invisible characters that can hide instructions, nothing more.
- **Anything that does not pass a hook,** such as what you paste into a chat window outside
  the agent, or other tools and extensions.

## Known limits

These are the limits a user can hit with the default setup. Each quickstart links to the
rows for its host.

| Limit | Hosts | What happens | What to do |
| --- | --- | --- | --- |
| <a id="limit-runtime-commands"></a>Commands built when they run | All | Self-protection reads a command's text before it runs. It cannot see a command that is put together only when it runs: text built by `printf` and piped to a shell, base64 decoded and then run, or a script fetched with `curl … \| sh`. Such a command can change or remove GuardTrellis's hooks and config. | Run `guardtrellis doctor` after a session you did not watch: it reports hook entries that were changed or removed. Use managed settings and the host's approval for shell commands. |
| <a id="limit-copilot-prompts"></a>Copilot prompts are replaced, not stopped | Copilot | The model receives a notice instead of a prompt with a secret. Your screen and Copilot's session files under `~/.copilot` keep what you typed. If the hook crashes, hangs or is missing, the prompt is replaced too. If the shell that runs the hook is stopped, or Copilot CLI is older than 1.0.115 and the agent is already working, the prompt goes through. | Keep Copilot CLI current. If you pasted a real secret, treat it as exposed on that machine. |
| <a id="limit-background-output"></a>Slow and background commands | Copilot, Codex | Copilot moves a command that runs over 30 seconds to the background, as it does one the agent starts there. When it finishes, Copilot adds the output to the conversation with no hook. A background agent's report arrives the same way in both apps. What the agent read was checked, but the report is not checked again. Codex shows what a command has printed so far after about 10 seconds, before the hook that checks its output. A secret in that output reaches the model. | Have long commands write to a file. Reading the file is checked. |
| <a id="limit-cursor-shell-output"></a>Cursor shell output is not masked | Cursor | The output of shell commands and Cursor's own tools reaches the model unmasked. The model is told the finding codes. Only MCP output is masked. | Keep secrets out of what the agent's commands print. |
| <a id="limit-weak-findings"></a>Weak findings only warn | All | Under `agent-default`, `secrets` and `privacy`, JWTs, Google API keys, AWS secret keys, Datadog keys, generated values of names such as `DB_PASSWORD`, and `Authorization: Bearer` tokens warn in prompts, file reads and tool arguments. A warning lets the text through. | Set `secret_weak = "block"` under `[policy.classes]` in your config. In Python, use `SecretScanner(weak_action=Action.BLOCK)`. |
| <a id="limit-encoded-budget"></a>Encoded text has a budget | All | The base64 pass decodes at most 256 encoded runs, or 1 MB of decoded text, per scan. Past that it stops and reports `coverage_partial_encoded`, which every policy treats as a warning. Harmless encoded text placed before an encoded secret can use up the budget, so the secret is not found and the text goes through with a warning. | Set `coverage_partial = "block"` under `[policy.classes]` in your config, if you accept more blocked calls. |
| <a id="limit-audit"></a>`audit` blocks nothing | All | Under `audit`, a scan error and more findings than the cap are warnings, like everything else. A check that could not run lets the action through. | Use `audit` only to try GuardTrellis out. Use a blocking policy for protection. |
| <a id="limit-confusables"></a>Look-alike letters from other scripts | All | Before matching, Cyrillic and Greek letters that look like Latin ones are mapped to Latin, and NFKC folds forms such as fullwidth letters. Look-alikes from other scripts, such as Armenian or Cherokee, in a token's prefix hide the token. | None yet. The risk is low: vendor prefixes are Latin. |
| <a id="limit-config-precheck"></a>Config files are pre-checked before parsing | All | Before Python's `tomllib` reads a config file, a small pre-check refuses keys with too many dots, which would make `tomllib` slow. It finds strings and comments on its own, so it could disagree with `tomllib` about where a string ends. Then a valid file could be refused, or a crafted file could load slowly. A refused file fails closed: every action becomes block. A project file can only make checks stricter, so it cannot weaken them this way. | Report a valid file that is refused. |

## Trust boundaries and assumptions

- **Local only.** The SDK and the binary make no network connections: no telemetry, no
  update checks. Tests enforce it ([privacy](privacy.md)). The one exception is
  `guardtrellis doctor --verify-attestation`, which runs `gh` or `cosign`, and they may use
  the network. Your agent host and its model provider receive whatever GuardTrellis lets
  through, under their own terms.
- **The agent is not trusted.** Its tool calls, the files it reads and the output it gets
  back may be written by an attacker (a cloned repository, a web page, an issue).
  GuardTrellis reads them as data, never runs them, and bounds what it reads: an event over
  16 MiB, or nested more than 200 levels deep, is a scan error.
- **You and your machine are trusted.** Your user and managed configuration, the binary at
  the stable path, the host's own settings and your operating-system account. Whoever
  controls your account controls GuardTrellis.
- **A repository is not trusted, and it is not powerless.** Its `.guardtrellis.toml` can
  only make GuardTrellis's checks stricter: its excludes are ignored, its allowlist entries
  match nothing without this install's salt, and a project file another user owns is
  ignored. But a repository's settings for the host itself can switch hooks off
  (`disableAllHooks`), switch the plugin route off (`enabledPlugins` set to `false` for
  GuardTrellis's plugin), or add hooks of its own (Claude Code's `.claude/settings.json`,
  Copilot's `.github/hooks/`). The backstops are managed settings, which an administrator
  deploys and a repository cannot override (for example Claude Code's
  `allowManagedHooksOnly`), and `guardtrellis doctor`.
- **What an agent with shell access can still do.** GuardTrellis judges the text of a
  command, not what it does when it runs, and the command runs as you. So the agent can:
  - send a file somewhere without its contents ever being text GuardTrellis sees, for
    example `curl --data @.env https://…`: the command names the file, not the secret;
  - write a secret into another file or program that GuardTrellis never reads;
  - change GuardTrellis's config or hooks by a route self-protection does not follow
    (below), which `guardtrellis doctor` reports afterwards but cannot undo;
  - use any network access your machine has.

  Use the host's own permissions for these: approval for shell commands, a sandbox, no
  network. GuardTrellis does not replace them.

## How it fails

- **Closed, where the host can block.** Every policy but `audit` answers block when
  GuardTrellis cannot decide: a scan error is a finding of its own (`scan_error`), and the
  policy blocks on it. That stops the action only where the host event can block. Where it
  cannot (every host's tool error text, Cursor's output from tools other
  than MCP), the channel table above says what is left. `audit` never blocks, not even at
  the deadline. A deny or block reason names finding codes and counts, never the matched
  text.
- **The deadline.** A hook gives up after 20 seconds with `deadline_exceeded`, which the
  policy decides like any scan error. That is shorter than every timeout
  `guardtrellis install` writes, so a slow check is decided by GuardTrellis instead of
  reaching a host timeout that would let the call through (Copilot).
- **Copilot's guard.** Copilot has no setting that blocks when a hook fails, so the command
  install writes answers for the hook. When `guardtrellis` is missing, crashes or takes longer
  than 25 seconds, the prompt is replaced, the call denied or the output withheld. Copilot
  still lets the event through if that shell itself is stopped or the machine stalls past
  Copilot's 30 seconds. A hook installed with `--policy audit` has no guard.
- **The latency budget.** A hook round trip for a 10 KB event must stay within 150 ms (p95)
  on Linux and macOS and 300 ms on Windows (`gates/thresholds.toml`). Every binary build is
  timed against it; the measurements are in [latency](spec/latency.md).
- **The audit log** never weakens enforcement: a record that cannot be written is skipped
  and the failure named on stderr; the decision stands. From the hook command spec:

> **Audit record.** The audit record is written before the answer, so a host that kills the
> hook after reading the answer does not lose it. The hook waits at most 50 ms for the audit
> log's lock; past that the answer goes out without the record and `lock_timeout` goes to
> stderr.

### When a hook cannot run

A missing, crashing or timed-out `guardtrellis` is up to the host. What each host does with a
hook that fails, event by event, from [host capabilities](spec/host-capabilities.md). Install
sets the blocking options named here, and on Copilot, which has none, its guard answers first:

| Host | Event | If the hook fails |
| --- | --- | --- |
| Claude Code | `UserPromptSubmit` | Proceeds, unless the handler sets `onFailure: "block"` (2.1.295+) |
| Claude Code | `UserPromptSubmit` with an `@file` | As above |
| Claude Code | `PreToolUse` on `Read` | As above |
| Claude Code | `PreToolUse` on `Bash`, `WebFetch`, MCP | As above; a timed-out `PreToolUse` hook does not block unless `onFailure: "block"` |
| Claude Code | `PostToolUse` | Exit 2 only shows stderr to the model, since the tool already ran |
| Claude Code | `PostToolUseFailure` | Same |
| Codex | `UserPromptSubmit` | Proceeds, unless the handler sets `onFailure: "block"` (0.173+) |
| Codex | `PreToolUse` | Proceeds, unless the handler sets `onFailure: "block"` (0.173+) |
| Codex | `PostToolUse` | Proceeds, unless the handler sets `onFailure: "block"` (0.173+) |
| GitHub Copilot | `userPromptTransformed` | Proceeds |
| GitHub Copilot | `preToolUse` | A crash or non-zero exit denies the call; a timeout lets it through |
| GitHub Copilot | `preToolUse` on `view` | As above |
| GitHub Copilot | `postToolUse` | Proceeds |
| Cursor | `beforeSubmitPrompt` | Proceeds unless `failClosed: true` |
| Cursor | `preToolUse` on `Read` | Proceeds unless `failClosed: true` |
| Cursor | `beforeReadFile` | Proceeds unless `failClosed: true` |
| Cursor | `beforeTabFileRead` | As above |
| Cursor | `beforeShellExecution` | As above |
| Cursor | `beforeMCPExecution` | As above |
| Cursor | `postToolUse` | Proceeds |
| Cursor | `afterShellExecution` | — |
| Cursor | Agent edits with Cursor's own edit tool | — |

So after a tool ran, a hook that fails lets the tool's output through unchecked on Claude
Code, Copilot and Cursor; only Codex, from 0.173 with GuardTrellis's `onFailure: "block"`,
blocks it. Before an action, a failed hook blocks only where its row says so.

### Scan error codes

Each of these is a `scan_error` finding, which every blocking policy blocks on where the
host event can block:

- the event cannot be read: `event_too_large`, `event_invalid_json`, `event_too_deep`,
  `event_bad_shape`, `event_unknown`;
- the check could not finish: `internal_error`, `deadline_exceeded`,
  `scan_budget_exceeded`, `text_limit_exceeded`, `mask_limit_exceeded`, `scanner_error`,
  `scanner_timeout`, `connection_string_limit_exceeded`, `stripe_key_limit_exceeded`;
- library and editor checks, where the input is not text or a validation the caller asked
  for failed or could not run: `invalid_text_type`, `json_invalid`, `json_duplicate_key`,
  `json_non_finite`, `json_object_required`, `json_too_deep`, `json_schema_mismatch`,
  `json_schema_work_limit`, `tool_not_allowed`, `callback_error`, `callback_timeout`,
  `connection_string_configuration_error`.

Two more classes say a check was incomplete without failing it: `coverage_partial` (a
decoding pass ran out of budget, so something may have been missed; a warning), and
`over_cap` (more findings than the reporting cap: under the blocking policies, blocked in
prompts, file reads and tool arguments, and masked in tool output and error text).

## Self-protection

An agent may try to switch GuardTrellis off. What the hooks do about it, from the
[hook command spec](spec/hook-cli.md):

> **Self-protection is best effort, precision first.** Commands that would change
> GuardTrellis's own hook entries, host config files, config or binary are denied;
> `guardtrellis doctor` detects GuardTrellis entries changed or removed since install, and
> host-side managed hook settings are the backstop.

> **Shell.** Commands are parsed, never run. Wrappers and their options are followed
> (`sudo`, `doas`, `env`, `nice`, `ionice`, `timeout`, `nohup`, `stdbuf`, `time`, `xargs`),
> and the string given to `env -S`/`--split-string` is split and read as the command. A
> shell's `-c` string is followed (`sh`, `bash`, `zsh`, `dash`, `ksh`, `tcsh`, `csh`,
> `mksh`, `yash`, `rbash`, `fish --command`, `eval`), four levels deep. A `-c` script's
> following words are its `$0`, `$1`…, and variables assigned before it (`export`, `declare`
> and kin included) reach it. xargs reads names from its input (`echo`, `printf`, `ls`,
> `realpath`, `cat FILE`, `-a FILE`, `< FILE`, `<<<`, and what an earlier `find`'s tests
> match; a regular file of at most 1 MiB), and what they name is checked for every program
> it runs that is not a known reader. A tool call whose commands take over 5 s of CPU to
> read (git index and archive reads aside) is denied (`self_protection_budget_exceeded`).
> A here-doc's text is data (`cat > f.py <<'EOF'`); it is read as commands only when a shell
> or interpreter on its lines may run it (`bash <<EOF`, `cat <<EOF | sh`), when the tool
> call runs the file it is written to (`sh f`, `. f`, `python3 f`, `./f`) or one not known
> exactly, or when bash may end it elsewhere. Not followed: shell functions, `case` bodies,
> backticks and `$(…)` inside arguments, a command fed to a shell on stdin (`echo … |
> bash`, `bash <<<`), interpreters (`python3 -c`, `perl -e`, `awk`),
> words built at run time, git run under another name (a copy or a link), other wrappers
> (`setsid`, `flock`, `script`, `unshare`…), a script written with a file tool and then
> run, or with a here-doc and run by a later tool call, a here-doc fed to xargs (`xargs rm
> <<EOF`), the arguments of a multi-line `-c` script, `find` and `git` inside a script fed
> by xargs, `find -L` through a link, and protected files in nested projects.

**The boundary.** Self-protection reads a command's text before the command runs. A hook
sees the command, not what it does, so a command put together only when it runs gets
past it: text built by `printf` and piped to a shell, base64 decoded and then run, a
script fetched with `curl … | sh`, or a script the agent wrote earlier. `guardtrellis
doctor` detects the result afterwards; it cannot prevent it
([known limits](#limit-runtime-commands)).

In a git repository whose work tree holds a GuardTrellis host config, some git commands that
would change or remove it are denied; the spec lists exactly which. These are not:

> **Allowed, and left to doctor:** branch and commit switches, `merge`, `pull`, `rebase`,
> `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`, `pop` and `branch`, a
> discarding command after the change was staged with `git add`, aliases, hooks, filters and
> other programs set in a git config file or through `GIT_CONFIG_*`, `-c` settings other
> than those above, `ext::` and `fd::` transports, and `clean`/`stash -u` when ignore rules
> cannot be read.

On the plugin route, the hooks also deny `claude plugin disable`, `uninstall` and `remove`
of GuardTrellis's plugin, `claude plugin marketplace remove guardtrellis`, and edits to, or
the removal of, the plugin's folders (Claude Code's and Cursor's).

The backstops:

- **`guardtrellis doctor`** checks the binary against its build manifest, each host's hooks
  against what `install` wrote, the policy every scope runs, and each host's version. Run
  it after an agent session you did not watch, or on a schedule across a fleet. For plugins,
  from the spec:

> A host plugin counts as a GuardTrellis route only when it runs: identified by its
> manifest, its hook commands canonical, its winning `enabledPlugins` entry `true` at every
> scope that applies, hooks not disabled, and failing closed; a plugin that no settings file
> enables is no route. Entries in an older form are reported with `guardtrellis upgrade` as
> the fix. Codex older than 0.173 (no `onFailure: "block"`) is warned about.

- **Managed settings.** An administrator can install GuardTrellis's hooks in a host's
  managed configuration, owned by root, where an agent running as you cannot edit them:
  with `guardtrellis install <host> --scope managed`, or the managed files the arms ship,
  Claude Code's [managed-settings.json](../arms/claude-code/managed/managed-settings.json)
  (or the [plugin entry](../arms/claude-code/managed/managed-settings.plugin.json) that
  enables GuardTrellis's plugin from its marketplace), Codex's
  [requirements.toml](../arms/codex/managed/requirements.toml) and Cursor's enterprise
  [hooks.json](../arms/cursor/managed/hooks.json). GuardTrellis's own managed config can
  lock the policy. Copilot's managed scope is not written yet.

## Data handling

Nothing leaves your machine. GuardTrellis keeps, on it, what [privacy](privacy.md) lists:

- **The audit log,** one line per checked event, private to you. A record holds finding
  codes and counts, the host, event, policy, action and timing; never the checked text,
  what matched or where, file paths, prompts, command lines or user names. It is not a
  complete record: when the hook cannot take the log's lock within 50 ms, or cannot write,
  the event has none.
- **Install receipts.** For each host config file `guardtrellis install` edits, a receipt
  in an `installs` folder beside the audit log's (whether the file existed, what install
  created, the policy, a digest of the entries); and in each installed version's folder an
  `install-receipt.json` (version, source, the build manifest's SHA-256, the stable path).
- **The program,** one folder per version under `~/.local/share/guardtrellis` (or
  `$XDG_DATA_HOME/guardtrellis`; on Windows `%LOCALAPPDATA%\Programs\GuardTrellis`), a
  stable `bin/guardtrellis` that points at the current one, and an empty
  `.self-install.lock`.
- **Its hook entries** in a host's own config files, and for a Cursor project the list of
  sensitive files it adds to `.cursorignore`: written by `guardtrellis install`, removed by
  `guardtrellis uninstall`.
- **The fingerprint salt** (only once you allowlist something): 32 random bytes in your user
  config directory, readable only by you, created on first use (`guardtrellis fingerprint`).
- **Allowlist fingerprints** you add to a config file: HMAC-SHA256 of a secret value, keyed
  by that salt. Without the salt they match nothing; with it, someone can test a guessed
  value against them, so keep both as private as the values.

Locations, and how to turn the log off or delete it, are in [privacy](privacy.md).

## Supply chain

- **Build manifest.** Each binary build lists every file with its SHA-256
  (`guardtrellis-manifest.json`). Its own hash is the build's identity: the install
  scripts, the VS Code extension's `self-install` and `guardtrellis doctor` check every file
  against it.
- **SHA256SUMS** lists every file of the release except the install scripts and the trusted
  root (`trusted_root.jsonl`), which the install scripts pin by hash instead, and the
  attestation and signature bundles. A changed file or list is refused before anything
  runs.
- **Attestation and signing (Wave 4).** The [proposed release workflow](platform-release.md)
  blocks signing and publication. CI builds are for testing. The release design binds
  GitHub provenance and Sigstore signatures to the version tag and workflow. It requires
  native signing on macOS and Windows. The install scripts already refuse an archive whose
  attestation `gh` or `cosign` cannot verify, and `guardtrellis doctor
  --verify-attestation` re-checks an installed binary.
- **A stable path.** Hooks call the binary by one absolute path that survives upgrades:
  `$XDG_DATA_HOME/guardtrellis/bin/guardtrellis` (`~/.local/share/guardtrellis/bin/guardtrellis`
  without `XDG_DATA_HOME`), or `%LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe`.
  An upgrade switches it in one step, links owned by another user are refused, and hooks
  never look the binary up on `PATH`.
- **Release builds.** Every artifact is built from the one `VERSION` and checked before it
  is published: `scripts/release/dry_run.py` takes the binaries from binaries.yml (Linux
  built in manylinux2014, so they need glibc 2.17 at most), builds the rest, and runs each
  store's own offline checks. A CycloneDX SBOM sits next to each archive, wheel, sdist and
  VSIX. Tools are pinned: actions by commit, uv and npm packages by hash.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md). A way around anything this page says holds is a
vulnerability; a gap listed here is known, but a worse consequence of one is still worth
reporting privately.
