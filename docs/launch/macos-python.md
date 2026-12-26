# Try GuardTrellis on a Mac with Python

[Coverage](README.md) · [Release requirements](distribution.md) · [Report a problem](../../SUPPORT.md)

**For reviewers with an existing Python installation.** Run the 0.3.0 CLI
and user hooks from a private virtual environment. This route needs no
GuardTrellis installer or Apple Developer Program membership. The public
SDK remains [0.2.1](https://pypi.org/project/guardtrellis/0.2.1/).

Use a disposable macOS account with no other GuardTrellis installation. Get the full
40-character commit to try from the person who invited you, and review that source
before running it. Start in a trusted empty directory in a
fresh terminal with no active environment or custom client home paths.
Use invented inputs. Leave macOS security settings in place. Stop if a
download, signature or trust check fails.

## Install the CLI

Use Git, [uv](https://docs.astral.sh/uv/) and a trusted
[Python 3.12](https://docs.python.org/3.12/using/mac.html) on your path.
This fetches that commit and builds the SDK locally. Replace `FULL_COMMIT` first.
The [locked sync](https://docs.astral.sh/uv/concepts/projects/sync/) checks the
runtime dependency versions. Dependencies include native code.
Keep `--no-default-groups` to exclude all [development groups](https://docs.astral.sh/uv/concepts/projects/dependencies/#default-groups).
Excluding only `dev` can still install LangGraph and its dependencies.
Setup stops if the dedicated review directory already exists.

```sh
(
  set -eu
  umask 077
  rev=FULL_COMMIT
  case "$rev" in
    *[!0-9a-f]*|'') echo 'Supply the reviewed 40-character Git commit.' >&2; exit 1 ;;
  esac
  test "${#rev}" -eq 40 || { echo 'Expected 40 hexadecimal characters.' >&2; exit 1; }
  root="$HOME/.guardtrellis-mac-review"
  mkdir "$root"
  git init -q "$root/source"
  cd "$root/source"
  git fetch -q --no-tags --depth=1 https://github.com/guardtrellis/guardtrellis.git "$rev"
  git checkout -q --detach "$rev"
  test "$(git rev-parse HEAD)" = "$rev"
  UV_PROJECT_ENVIRONMENT="$root/venv" uv sync --project sdk --locked \
    --no-default-groups --no-editable --no-python-downloads --python python3.12
  cd "$root"
  uv pip check --python "$root/venv/bin/python"
  uv pip tree --python "$root/venv/bin/python"
  "$root/venv/bin/python" -I -m guardtrellis version --json
)
```

Check the dependency tree before installing hooks. The CLI needs `jsonschema`,
`referencing` and their dependencies. Stop if you see `langgraph`, `langsmith`
or `orjson`. Continue only after the command succeeds and reports version `0.3.0`,
protocol `1` and `frozen: false`. In a fresh terminal, try a local check.
The result should include `redact` and `pii_email`.

```sh
gt_py="$HOME/.guardtrellis-mac-review/venv/bin/python"
printf '%s\n' 'Send a note to sam@example.org.' |
  "$gt_py" -I -m guardtrellis check --stdin --stage input --policy privacy --format json
```

## Try one agent

Choose the installed client below. Start with a preview. Keep configuration
output private. Check the target file and the absolute interpreter path.
Look for `-I -m guardtrellis` and the privacy policy. Stop for an unexpected path, another
installation or changes to unrelated hooks.

```sh
host=claude-code
"$gt_py" -I -m guardtrellis install "$host" --scope user --policy privacy --dry-run
```

If the preview matches, close the client and apply it to this test account.
After restarting the client, the hook uses that interpreter even in new shells.
`-I` keeps Python from importing a same-named module in the working directory.

```sh
"$gt_py" -I -m guardtrellis install "$host" --scope user --policy privacy
"$gt_py" -I -m guardtrellis doctor --host "$host"
```

| Host value | What to verify after restarting the client |
| --- | --- |
| `claude-code` | An ordinary prompt works. Under privacy, a prompt containing the example address should stop before the model. |
| `codex` | Use `/hooks` to inspect all three commands. Only trust the expected paths and policy. An untrusted hook can let a prompt through. Repeat after any command change. |
| `copilot` | Test CLI user hooks for prompts and selected tool calls. A hook that times out, and failed tool output, can let text reach the model. The portable and cloud setups use different installation paths. |
| `cursor` | Check configuration and removal only. Desktop enforcement remains unverified. |

A healthy `doctor` result describes the configuration. It cannot confirm trust
or what reached a model. Compare a harmless control with a fictional test
using the [first-use procedure](beta.md). Skip native installation, plugin
setup and portable hooks in this trial.

## Optional VS Code development build

Use Node.js 22, npm and desktop VS Code. Build the editor from the same commit,
beside the CLI in a second working tree.

```sh
(
  set -eu
  umask 077
  root="$HOME/.guardtrellis-mac-review"
  rev="$(git -C "$root/source" rev-parse HEAD)"
  test -x "$root/venv/bin/guardtrellis"
  git -C "$root/source" worktree add -q --detach "$root/editor" "$rev"
  cd "$root/editor/arms/vscode"
  test "$(git rev-parse HEAD)" = "$rev"
  npm ci --ignore-scripts --no-audit --no-fund
  npm run build
  printf 'CLI path for User Settings = %s\n' "$root/venv/bin/guardtrellis"
)
```

After the build succeeds, use the `code` command to start a separate
development window. This disables other extensions for the trial.

```sh
root="$HOME/.guardtrellis-mac-review"
code --new-window --disable-extensions --user-data-dir "$root/user-data" \
  --extensions-dir "$root/extensions" --extensionDevelopmentPath="$root/editor/arms/vscode"
```

In **User Settings** in that window, set `guardtrellis.binaryPath` to the
printed absolute CLI path outside the workspace. Keep Settings Sync off.
In a new text file, select the example sentence. Run **Prepare Checked Draft**
under GuardTrellis. Confirm that the preview masks the address and the source
stays unchanged. Discard the preview.
Keep agent setup in the terminal. The platform VSIX uses its own bundled
executable and ignores this setting.

## Change paths or remove the trial

Keep the environment and its underlying Python available while hooks point
to them. To test a replacement, verify it in a separate directory. Use its
interpreter to preview `upgrade "$host" --dry-run`. This can update every
installed scope for that host. Proceed with `upgrade "$host"` only when the
preview covers just the intended test hooks. Run `doctor` again, restart
and check trust. Keep the old path available for rollback.

To remove the trial, close the clients. Set `gt_py` and `host` again if you
changed terminals. Preview the removal first.

```sh
"$gt_py" -I -m guardtrellis uninstall "$host" --scope user --dry-run
```

If only the expected entries would change, apply the removal.

```sh
"$gt_py" -I -m guardtrellis uninstall "$host" --scope user
```

Repeat for every tested client. Confirm the GuardTrellis entries are gone,
unrelated settings remain and a normal session works. If removal fails,
keep the environment for repair. Once clear, close the development window
and move only the dedicated review directory to the Trash. Review any
[local audit data](../privacy.md) separately.

## What this establishes

A successful trial covers user hooks, on that commit, with the client versions you used. The
[real-client tests](../../e2e/README.md) use synthetic data and a local model recorder, and
also stage test launchers for other delivery routes. Only user hooks are in scope here.

The [release requirements](distribution.md) still apply. Test Intel Macs,
installation without Python, signing, notarisation, store delivery and managed
deployment separately before making claims about those routes.
