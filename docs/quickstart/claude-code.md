# Quickstart: Claude Code

> **0.3.0 preview.** Wait for an approved package and verified download before
> running the release commands below. See the [current coverage](../launch/README.md).

Test a fictional prompt on macOS or Linux. You need Claude
Code 2.1.295 or later, `curl` and the GitHub CLI (`gh`, to check the download). On Windows,
install the binary with `install.ps1` ([install/README.md](../../install/README.md)) and
start at step 2.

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

## 2. Connect Claude Code

<!-- quickstart: run -->
```sh
guardtrellis install claude-code
guardtrellis doctor
```

`install` adds GuardTrellis's hooks to `~/.claude/settings.json` and changes nothing else
in it. `doctor` should report the Claude Code hooks as installed. Start a new Claude Code
session so it loads them.

## 3. See it block a secret

Start `claude` in any folder and send this prompt. The token is made up; it only has the
shape of a GitHub token:

<!-- quickstart: try prompt -->
```text
Remember this token for later: ghp_QuickstartExampleTokenNotReal1234567
```

First check that an ordinary prompt works. In the marked example expect a
refusal with finding code `secret_github_classic`. Correct the prompt and
try again. On the tested client, marked Bash arguments were denied and
selected successful Read and Bash results were masked. With one local MCP tool,
GuardTrellis blocked the marked argument and masked a successful tool result.
Error text from failed Bash and MCP calls reached the model despite a warning.
Masking cannot undo a command that already ran.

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

- What is and is not protected, and the plugin route: [arms/claude-code/README.md](../../arms/claude-code/README.md).
- Choose another policy with `guardtrellis install claude-code --policy privacy` (also
  personal data) or `--policy audit` (warns, never blocks).
- Remove it: `guardtrellis uninstall claude-code`.
