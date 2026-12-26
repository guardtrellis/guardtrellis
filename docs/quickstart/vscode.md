# Quickstart: VS Code

> **0.3.0 preview.** Wait for a verified package for your platform before
> following the release instructions. See the [current coverage](../launch/README.md).

Check a fictional draft and a diagnostic in a trusted local desktop workspace.
The Copilot CLI setup below is optional. Native chat, completions and VS Code
agent mode are outside this check.

## 1. Install the extension

After release, verify the extension built for your platform. Use the approved
Marketplace listing or the matching `.vsix` from the release
(`guardtrellis-vscode-<platform>-0.3.0.vsix`, for example `linux-x64`, `darwin-arm64` or
`win32-x64`) and install it:

```sh
code --install-extension guardtrellis-vscode-linux-x64-0.3.0.vsix
```

The extension carries the `guardtrellis` binary and checks every file of it against its
build manifest before using it. It needs no account, key, Python or network connection.
Use a new folder you control. Check that it is trusted before testing. The
extension stays inactive in Restricted Mode. Never trust an unfamiliar project
to enable a command.

## 2. Check setup and decide whether to use agent hooks

The first time the extension starts, it asks whether it may place a verified copy of its
binary at the stable path agent hooks use (`~/.local/share/guardtrellis/bin/guardtrellis`,
or `%LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe`). Choose **Allow**
only if you want that separate installation. Draft checks use the copy bundled
in the platform VSIX. Run
**GuardTrellis: Check Setup** from the Command Palette: it checks a fixed fictional draft
and shows which binary and version it used.

## 3. See it flag a secret

Create a file `demo.env` in the folder with this line. The token is made up; it only has
the shape of a GitHub token:

```text
GITHUB_TOKEN=ghp_QuickstartExampleTokenNotReal1234567
```

About half a second after you stop typing, the **Problems** panel lists
`secret_github_classic` for that line, never the token itself. Select the line and run
**GuardTrellis: Prepare Checked Draft**: the draft shows `GITHUB_TOKEN=[SECRET]`, ready to
share instead of the original.

## 4. Optional local Copilot CLI hooks

Run **GuardTrellis: Set Up GitHub Copilot Hooks**. It shows the change to
`~/.copilot/hooks/guardtrellis.json` as a diff and writes it when you confirm.
Check the scope and policy before applying it. Repeat setup with the same
options to confirm there is no further change. Follow the [Copilot CLI
guide](copilot.md) for a synthetic tool-result test. Failed tool errors can reach the
model. A timeout may let a prompt or an action through. The cloud agent needs separate
repository setup. Editor diagnostics permit edits.

## What it does not stop

GuardTrellis reads each command before it runs, not what it does when it runs. A command
that is put together only when it runs can get past it: text built by `printf` and piped
to a shell, base64 decoded and then run, or `curl … | sh`. Such a command can remove
GuardTrellis's hooks. Run the binary's `guardtrellis doctor` (at the stable path from
step 2) after a session you did not watch: it reports hook entries that were changed or
removed ([known limits](../security-model.md#limit-runtime-commands)).

Weaker evidence, such as a JWT or a Google API key, only warns, and a warning lets the text
through ([known limits](../security-model.md#limit-weak-findings)).

## Next

- Settings, the policy commands and the limits: [arms/vscode/README.md](../../arms/vscode/README.md).
- Copilot CLI in a terminal: [copilot.md](copilot.md).
- Remove the hooks with **GuardTrellis: Remove Hooks** before uninstalling the extension.

This quickstart is not tested end to end here: its steps after the install are editor
commands, and VS Code cannot run in the test environment. The Copilot hooks it sets up are
the ones [copilot.md](copilot.md)'s test checks.
