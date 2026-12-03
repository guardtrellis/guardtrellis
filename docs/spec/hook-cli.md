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
- **Self-protection is best effort, precision first.** Commands that would change
  GuardTrellis's own hook entries, host config files, config or binary are denied;
  `guardtrellis doctor` detects GuardTrellis entries changed or removed since install, and
  host-side managed hook settings are the backstop.
  - **Shell.** Commands are parsed, never run. Wrappers and their options are followed
    (`sudo`, `doas`, `env`, `nice`, `ionice`, `timeout`, `nohup`, `stdbuf`, `time`, `xargs`),
    and the string given to `env -S`/`--split-string` is split and read as the command. A
    shell's `-c` string is followed (`sh`, `bash`, `zsh`, `dash`, `ksh`, `tcsh`, `csh`, `mksh`,
    `yash`, `rbash`, `fish --command`, `eval`), four levels deep. Not followed: shell
    functions, `case` bodies, backticks and `$(…)` inside arguments, a command fed to a shell
    on stdin (`echo … | bash`, `bash <<<`), interpreters (`python3 -c`, `perl -e`, `awk`),
    words built at run time, git run under another name (a copy or a link), other wrappers
    (`setsid`, `flock`, `script`, `unshare`…), and a script written with a file tool and then
    run.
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

The editor protocol. Without `--protocol`, the 0.2.1 behaviour (one file or stdin, a stage,
a policy, text or JSON output) is unchanged. With `--protocol 1`, it reads one request and
writes one response as defined in `protocol-v1.schema.json`.

## `guardtrellis install <host> [--scope user|project|managed] [--policy NAME] [--dry-run]`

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

## `guardtrellis upgrade [<host>...] [--dry-run]` and `guardtrellis uninstall <host> [--scope ...]`

`upgrade` re-installs every scope where GuardTrellis is installed so its entries call the
running binary, keeping the policy those entries run (see `install`); it refuses, before
writing anything, when any scope's entries and receipt disagree. Run it after the binary
moves (a new version at a new path); `doctor` says when. `uninstall` removes exactly what
`install` wrote, leaving the config byte-identical to before.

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
