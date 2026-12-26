# Arms

Arms connect GuardTrellis to the tools people code with. Each one is thin: packaging, host
config templates, setup and remove instructions, and docs. None holds detection, policy,
masking or chunking logic; the SDK (`sdk/`) decides everything, through one door, the
`guardtrellis` command ([docs/spec/hook-cli.md](../docs/spec/hook-cli.md)). Every agent hook
runs

```sh
guardtrellis hook <host> --protocol 1 [--policy NAME] --event <Event>
```

with the event on stdin and the host's answer on stdout.

| Arm | Host | Routes | Docs |
| --- | --- | --- | --- |
| [`claude-code/`](claude-code/) | Claude Code (2.1.295+) | Plugin from the GuardTrellis marketplace, or `guardtrellis install claude-code`; managed settings for organisations | [README](claude-code/README.md) |
| [`codex/`](codex/) | Codex | `guardtrellis install codex` plus Codex's trust step; `requirements.toml` for organisations | [README](codex/README.md) |
| [`copilot/`](copilot/) | GitHub Copilot CLI and cloud agent | `guardtrellis install copilot` for you; a portable `.github/hooks` file and `copilot-setup-steps.yml` for a repository | [README](copilot/README.md) |
| [`cursor/`](cursor/) | Cursor | Plugin from the GuardTrellis marketplace, or `guardtrellis install cursor`; enterprise hooks for organisations | [README](cursor/README.md) |
| `vscode/` | VS Code | The extension (WS2.5) | its README |

## Rules every arm follows

- **Binary first.** Hooks call the binary by an absolute path, because desktop apps do not
  inherit the shell's `PATH`: the path `guardtrellis install` finds, or delivery's stable
  path, `${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis` (install.sh,
  `guardtrellis self-install`), as each user's shell expands it, refusing to run where that
  would not be an absolute path. That path survives upgrades, so an upgrade never rewrites a
  hook. Install the binary with a verified route
  ([install/README.md](../install/README.md)); never pipe a download into a shell.
- **One route per host.** A plugin and `guardtrellis install <host>` never run together:
  install refuses while GuardTrellis's plugin for the host runs, and `guardtrellis doctor`
  warns when both run. A plugin counts only when it really runs GuardTrellis's hooks, failing
  closed, and the host's settings let it run (`sdk/src/guardtrellis/cli/_plugins.py`); doctor
  reports one that does not.
- **Fail closed where the host can.** Claude Code (2.1.295+) and Codex (0.173+) entries carry
  `onFailure: "block"`, Cursor's `failClosed: true`; Copilot denies a tool call when its hook
  crashes. Every README says which failures still let an action through.
- **Gaps stated plainly.** Each README repeats, for its host, the rows of the decision
  table's "What the table leaves unprotected" ([docs/spec/decision-table.md](../docs/spec/decision-table.md)).
- **No user paths in what ships.** Templates name the stable path as the shell expands it,
  or a system path for managed config, never a home folder.
- **Nothing copied by hand.** Every hook entry in every template is generated from the
  SDK's own install planner (`tests/arms/gt_arms.py`), and `tests/arms/` fails when one
  differs from what `guardtrellis install` writes.
- **Setup and remove leave other config alone.** Install adds only GuardTrellis's entries;
  uninstall restores the file byte for byte. Plugins are added and removed by the host.

## Tests

```sh
uv run --frozen --project sdk python -m pytest -q tests/arms     # in the SDK's environment
uv run --frozen --project sdk python tests/arms/gt_arms.py --check   # stale templates
uv run --frozen --project sdk python tests/arms/gt_arms.py --write   # regenerate them
```

They check: templates equal the SDK's output; manifests pass each host's schema (published
ones are vendored under `tests/arms/schemas/` with their source and date, and Claude Code's
own `claude plugin validate --strict` runs where Claude Code is installed); no template
names a user path; install and uninstall through each route keep unrelated config byte for
byte; every README carries its host's gap rows word for word; and arms hold no Python or
detection logic (`scripts/check_duplication.py`). CI: `.github/workflows/arms.yml`.

## Real-host checks

The E2E suite's real-hosts tier (`python e2e/run.py --tier real-hosts`; drivers in
`e2e/tests/test_real_hosts*.py`, see [e2e/README.md](../e2e/README.md)) installs each arm's
route in a sandbox and runs the host's own CLI, confined, against a loopback model, with a
benign control beside every scenario. Results from the arms' own runs are in
`tests/arms/evidence/` (3 Dec 2026, Linux x64); the suite writes new ones to `e2e/evidence/`:

| Host | Route | Checked |
| --- | --- | --- |
| Claude Code 2.1.335 | Plugin, and `guardtrellis install claude-code` | Prompt blocked; Bash call with a secret denied; Read and Bash output masked; `.env` read denied. Plugin only: with the binary missing, a benign prompt and a benign Bash call are blocked; an agent's `claude plugin disable guardtrellis@guardtrellis` is denied, plain, behind `nice`, inside `bash -c` and through `xargs`; once the user disables it, or no settings file enables it, its hooks stop and doctor fails while install proceeds; install refuses while it runs |
| Codex 0.173.0 | `guardtrellis install codex` (trusted for the run) | Prompt blocked; shell call with a secret denied; shell output with a secret replaced by GuardTrellis's masked reason; with the binary missing, the prompt is blocked and the model gets no request; untrusted hooks do not run |
| Copilot CLI 1.0.119 | `guardtrellis install copilot`, and the portable repository file | Bash call with a secret denied; Bash output masked; a secret in a prompt replaced by a notice before the model sees it |
| Cursor | | Not run: Cursor's CLI cannot be installed in this environment |

Each evidence file names the build it checked (`binary_identity`, the SDK's commit) and the
SHA-256 of the arm files the route read (`arm_files`). Scenarios recorded: Claude Code install
route 5, plugin route 13, Codex 5 (one a documented route condition), Copilot 6 (two the
documented prompt gap).

## Versions

Every plugin and marketplace manifest carries the root `VERSION` (`scripts/check_version.py`).
