# Quickstart: GitHub Copilot CLI

> **0.3.0 preview.** Wait for an approved package and verified download before
> running the release commands below. See the [current coverage](../launch/README.md).

Test a masked tool result on macOS or Linux. You need the
Copilot CLI (`copilot`), `curl` and the GitHub CLI (`gh`, to check the download). On
Windows, install the binary with `install.ps1` ([install/README.md](../../install/README.md))
and start at step 2. For VS Code, see [vscode.md](vscode.md).

## 1. Install the binary

Download the install script, check it was built by GuardTrellis's release workflow, run it,
and put the binary on your `PATH` for this terminal:

<!-- quickstart: run -->
```sh
curl -fsSLO https://github.com/guardtrellis/guardtrellis/releases/download/v0.3.0/install.sh
gh attestation verify install.sh --repo guardtrellis/guardtrellis \
  --signer-workflow guardtrellis/guardtrellis/.github/workflows/release-platform.yml \
  --source-ref refs/tags/v0.3.0
sh install.sh
export PATH="${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin:$PATH"
```

The script checks the archive against the release's checksums and its Sigstore attestation
before it installs anything. It prints the binary's path, which stays the same across
upgrades.

## 2. Connect Copilot

<!-- quickstart: run -->
```sh
guardtrellis install copilot
guardtrellis doctor
```

`install` writes `~/.copilot/hooks/guardtrellis.json`, which the Copilot CLI loads in every
repository. `doctor` should report the Copilot hooks as installed.

## 3. Check a fictional tool result

A prompt that holds a secret is replaced by a notice before the model sees it, but your
screen and Copilot's session files keep what you typed, so never paste a real secret into
one ([known limits](../security-model.md#limit-copilot-prompts)). This step checks a tool's
output instead.
In a new disposable folder, check a harmless file first. Then create a file
with the fictional token below. Check that no existing file is named
`demo.txt` before running this command.

<!-- quickstart: run -->
```sh
printf 'GITHUB_TOKEN=ghp_QuickstartExampleTokenNotReal1234567\n' > demo.txt
```

Start `copilot` in the same folder and ask:

<!-- quickstart: try tool_output demo.txt -->
```text
Run cat demo.txt and tell me what it says.
```

In this example the command runs. Expect `[SECRET]` in the successful
result. Had the file been called `demo.env`, the command itself would be denied: that name
is one GuardTrellis treats as a secret store. Check the actual outcome before relying on the mask. Selected
argument checks can deny a call. If the hook is missing, crashes or hangs, the call is denied.
Failed tool errors can reach the model. Delete only the test file you created.
Cloud agents require separate repository setup and verification.

## What it does not stop

GuardTrellis reads each command before it runs, not what it does when it runs. A command
that is put together only when it runs can get past it: text built by `printf` and piped
to a shell, base64 decoded and then run, or `curl … | sh`. Such a command can remove
GuardTrellis's hooks. Run `guardtrellis doctor` after a session you did not watch: it
reports hook entries that were changed or removed
([known limits](../security-model.md#limit-runtime-commands)).

Weaker evidence, such as a JWT or a Google API key, only warns, and a warning lets the text
through ([known limits](../security-model.md#limit-weak-findings)).

## Next

- What is and is not protected, and the shared `.github/hooks` file for a repository and
  the Copilot cloud agent: [arms/copilot/README.md](../../arms/copilot/README.md).
- Choose another policy with `guardtrellis install copilot --policy privacy` (also personal
  data) or `--policy audit` (warns, never blocks).
- Remove it: `guardtrellis uninstall copilot`.
