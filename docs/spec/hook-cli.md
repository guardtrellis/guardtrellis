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
- **Audit record.** The audit record is written before the answer, so a host that kills the
  hook after reading the answer does not lose it. The hook waits at most 50 ms for the audit
  log's lock; past that the answer goes out without the record and `lock_timeout` goes to
  stderr.
- **Deadline and internal errors.** The internal deadline (20 s) is counted from the start of
  the hook and armed before policy and config are read, so a slow config load is inside it;
  the deadline's answer reads no config. Under `audit` the deadline answers the host's
  warning, or its plain allow, and exits 0; the code `deadline_exceeded` goes to stderr and the
  audit log. A deadline that passes before config is loaded fails closed under every policy,
  `audit` included, since the policy in force is not known yet. An internal error is a scan error with the code `internal_error`. Every policy
  but `audit` fails closed at the deadline or on an internal error; `audit` warns and exits 0.
- **Configuration.** No settings file is no error: the defaults apply. A configuration
  subsystem that cannot be loaded (`guardtrellis.config` does not import, or has no loader: a
  broken install) is: the hook fails closed under every policy, `audit` included, since a
  managed config it cannot read might forbid what it would allow; `check --protocol 1`
  answers `error` with `runtime_error`; `doctor` warns, with reinstalling as the fix.
- **Copilot's guard.** Copilot proceeds when a hook times out, and on a prompt or result when
  it crashes. So the command install writes for Copilot, unless it carries `--policy audit`,
  runs the hook under a guard in the same shell command. The guard prints the hook's answer
  only when the hook exits 0 (or 2 before a tool call) with one whole JSON object. When the hook
  is missing, crashes, answers anything else or runs past 25 s, the guard stops it and prints
  the event's own block. It fails closed even where a config file sets `audit`, since the
  policy in force is not known. It passes the host's stdout to the hook as the descriptor in
  `GUARDTRELLIS_GUARD_STDOUT`, which the hook only makes blocking.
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
  post-tool block) or a Copilot prompt (`modifiedTransformedPrompt`) for an event named by its payload or `--event`, it exits 0, because hosts
  apply stdout only on exit 0. `install` always passes `--event`.
- **Policy:** `--policy` overrides the configured policy for this call; default `agent-default`.
- **Protocol:** `--protocol 1` is required. A binary that does not speak the requested
  protocol cannot decide (see Exit codes), under every policy including `audit`, and says,
  on stderr and wherever the answer has room, which protocol it speaks; that a GuardTrellis
  version speaking the requested protocol must be installed; and that
  `guardtrellis install <host>` rewrites the hook for the running version.
- **Reasons:** a deny or block reason names finding codes and counts, never matched text,
  lengths or positions.
- **Self-protection is best effort, precision first.** Commands that would change
  GuardTrellis's own hook entries, host config files, config or binary are denied;
  `guardtrellis doctor` detects GuardTrellis entries changed or removed since install, and
  host-side managed hook settings are the backstop.
  - **Shell.** Commands are parsed, never run. Wrappers and their options are followed
    (`sudo`, `doas`, `env`, `nice`, `ionice`, `timeout`, `nohup`, `stdbuf`, `time`, `xargs`),
    and the string given to `env -S`/`--split-string` is split and read as the command. A
    shell's `-c` string is followed (`sh`, `bash`, `zsh`, `dash`, `ksh`, `tcsh`, `csh`, `mksh`,
    `yash`, `rbash`, `fish --command`, `eval`), four levels deep. A `-c` script's following
    words are its `$0`, `$1`…, and variables assigned before it (`export`, `declare` and kin
    included) reach it. xargs reads names from its input (`echo`, `printf`, `ls`, `realpath`,
    `cat FILE`, `-a FILE`, `< FILE`, `<<<`, and what an earlier `find`'s tests match; a
    regular file of at most 1 MiB), and what they name is checked for every program it runs
    that is not a known reader. A tool call whose commands take over 5 s of CPU to read (git
    index and archive reads aside) is denied (`self_protection_budget_exceeded`). A
    here-doc's text is data (`cat > f.py <<'EOF'`); it is read as commands only when a shell
    or interpreter on its lines may run it (`bash <<EOF`, `cat <<EOF | sh`), when the tool
    call runs the file it is written to (`sh f`, `. f`, `python3 f`, `./f`) or one not
    known exactly, or when bash may end it elsewhere. Not followed: shell functions, `case`
    bodies, backticks and `$(…)` inside arguments, a command fed to a shell on stdin
    (`echo … | bash`, `bash <<<`), interpreters (`python3 -c`, `perl -e`, `awk`), words
    built at run time, git run under another name (a copy or a link), other wrappers
    (`setsid`, `flock`, `script`, `unshare`…), a script written with a file tool and then
    run, or with a here-doc and run by a later tool call, a here-doc fed to xargs (`xargs rm
    <<EOF`), the arguments of a multi-line `-c` script, `find` and `git` inside a script fed
    by xargs, `find -L` through a link, and protected files in nested projects.
  - **git, in a repository whose work tree holds a GuardTrellis host config.**
    - *Commands that target paths* are denied when their pathspec, or the paths a patch
      names, covers a host config: `checkout` or `restore` from a commit (`<commit> --`,
      `--source`) or with `-f`; `restore --staged`; `reset [<commit>] [--] <path>`; `rm`
      (`--cached` too); `mv`; `update-index`; `checkout-index -f <path>`; `--output`/`-o`
      naming one; and `apply` or `am`, `--cached` and `--index` included (with `--directory`,
      `-p` and quoted names, from a file, a here-doc or a pipe). Paths read from a file or
      stdin count as covering it.
    - *Commands that discard work-tree changes* (`reset --hard`, `--merge` or `--keep`;
      `stash` and `stash push`; `checkout -f` and `switch -f`; `read-tree -u`;
      `checkout-index -a -f`; and `checkout`/`restore` of a path or `.` from the index) are
      denied only when a tracked host config differs from its index entry, or when the index
      cannot say. A file that matches its entry once CRLF line endings are read as LF counts
      as unchanged. The index cannot say (`self_protection_git_index_unknown`) when it is over
      64 MiB or 2,097,152 entries, holds a path over 4,096 bytes, names a host config only in
      another spelling (case, Unicode, an NTFS short name), has more than 50,000 entries under
      a host config's directory in any spelling, is missing in a repository with commits, is
      a split index git could not merge, or cannot be read. A split index is merged with its
      shared index as git merges it.
    - *Commands that remove untracked files:* `clean -f` and `stash -u`/`-a` are denied when
      git would remove an untracked host config. `clean` without `-x` and `stash -u` leave
      ignored files alone, `clean -x` and `stash -a` remove them, `clean -X` removes only
      them, and `clean` without `-d` or a pathspec does not enter an untracked directory.
      Ignore rules are read from the `.gitignore` files, `.git/info/exclude` and
      `core.excludesFile` (default `$XDG_CONFIG_HOME/git/ignore`) with a simple matcher; when
      they cannot be read, the command is allowed.
    - Also denied: writing `.git/index` from the shell, `read-tree` without `-u` while a host
      config is tracked, a discard under `GIT_INDEX_FILE`, and `-c core.hooksPath`,
      `core.worktree`, `include.path` or `includeIf.*.path`. git's option grammar is followed
      (abbreviated long options, bundled flags, option values, `-C`, `--git-dir`,
      `--work-tree`). Aliases given with `-c` are expanded, and program settings given with
      `-c` (pager, editor, `core.sshCommand`, `core.fsmonitor`, `core.askPass`, external diff
      and textconv, filter, credential-helper, gpg and merge-driver programs) are read as
      commands.
  - **Allowed, and left to doctor:** branch and commit switches, `merge`, `pull`, `rebase`,
    `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`, `pop` and `branch`, a
    discarding command after the change was staged with `git add`, aliases, hooks, filters and
    other programs set in a git config file or through `GIT_CONFIG_*`, `-c` settings other
    than those above, `ext::` and `fd::` transports, and `clean`/`stash -u` when ignore rules
    cannot be read.
  - **Any repository.** A command that writes the work tree from the index (`checkout`,
    `checkout-index`, `restore`, `reset`, `stash`, `read-tree`, `switch`) is denied
    (`self_protection_git_index_refused`) when the index holds an entry git itself would
    refuse (outside the work tree, a `.git` component), since git could write outside the
    repository. The index is read as git 2.43 reads it: every entry, with git's tolerance for
    padding, NUL terminators and length fields; the blocks of an index entry offset table git
    may read instead; and a split index's shared index. An index over 1 GiB is not read, and
    the command is allowed. Nothing else about the index is a reason to deny where no host
    config is at stake.
- **Latency budget:** p95 round trip for a 10 KB event within `gates/thresholds.toml`
  (`[latency]`): 150 ms on Linux and macOS, 300 ms on Windows.

## `guardtrellis check [--protocol 1]`

The editor protocol. Without `--protocol`, the 0.2.1 command (one file or stdin, a stage,
a policy, text or JSON output; `sdk/docs/cli.md`): in 0.3.x it runs the `legacy-0.2` detector
profile by default, so a 0.2.1 command line decides as it did. `--profile default` opts in to
the current detector pack (whose weak formats warn, and a warning exits 0 with the text) and
`--stripe-keys` selects the Stripe account-key detector as in 0.2.2 (#117); either one makes the
report version 2 and names itself in it. In both profiles a check that would accept the text
but carries an incomplete-check code (the schema's `incompleteCode`) exits 3 with no checked
text. With `--protocol 1`, it reads one request and writes one response as defined in
`protocol-v1.schema.json`.

Each request is decided as the hooks decide: the engine, with the effective config for the
working directory (managed floors, allowlist, inline suppressions). A draft (stage `input`)
is judged like tool output (`tool_output`): the text is masked before it leaves the editor
(secrets under every blocking policy, personal details under `privacy`; `audit` only warns).
Any other stage is a `file_read_content`. An automatic check (`automatic: true`, the editor
checking an open file unasked) is always a `file_read_content`, decided like an agent's
event, so inline suppression markers never hide its findings. The request's profile names
the policy: `privacy`, `secrets` and `audit` as named, and `json` and `tool` are `secrets`
plus their validation, whose codes block. A `redact` decision returns the engine's masked
text. The text is at most 100,000 characters and 400,000 UTF-8 bytes (a request is at most
3,000,000 bytes); past either text limit the answer is `error` with `text_limit_exceeded`,
and past the request limit `error` with `packet_limit_exceeded` (the request is not read
further), never with the text. Only a complete check hands text back, within the same
limits (past them, `error` with `output_limit_exceeded`). Past the finding cap (more than 256
findings), whatever the decision, the answer is the one v1 pinned: `error` with the single
finding `finding_limit_exceeded`, without a position, and no text. With any other finding
code that says the check did not cover the whole text (the schema's `incompleteCode`:
partial coverage `coverage_partial_*`, a limit, budget or deadline reached, a failure, input
not scanned), a check that would allow, warn or redact is `error` instead, with those
findings and no text; `block` stays `block`. The VS Code extension runs `check` in the
document's workspace folder in trusted workspaces, so the project's config applies too.

## `guardtrellis install <host> [--scope user|project|managed] [--policy NAME] [--dry-run] [--portable]`

Writes the host's hook config so it calls this binary by its absolute path (desktop apps do
not inherit the shell's PATH). It only adds or replaces entries it owns, marked with a
`guardtrellis` identifier, and refuses to overwrite anything else. `--dry-run` prints the
change. `uninstall` removes exactly what `install` wrote, leaving the config byte-identical
to before. One install route per host: when a GuardTrellis plugin for that host is already
active, `install` says so and stops.

Every GuardTrellis entry is written in its canonical form from `install`'s own arguments
(binary, host, event, `--policy`). Claude Code handlers set `onFailure: "block"` on the events
that can block and `onFailure: "continue"` on `PostToolUseFailure`, which can only warn (there
`block` would do what exit 2 does: show stderr to the model after the tool has failed). Nothing is copied from existing entries, so an edited entry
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
receipt disagree; and whether config loads (a config file that fails closed, or a broken
configuration subsystem). A fix that reinstalls names the scope, and the `--policy` install recorded
only when the entries run it; otherwise `--policy NAME`. A host plugin counts as a
GuardTrellis route only when it runs: identified by its manifest, its hook commands
canonical, its winning `enabledPlugins` entry `true` at every scope that applies, hooks not
disabled, and failing closed; a plugin that no settings file enables is no route. Entries in
an older form are reported with `guardtrellis upgrade` as the fix. Codex older than 0.173
(no `onFailure: "block"`) is warned about. Exit 0 when every check passes, 1 when any warns.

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
