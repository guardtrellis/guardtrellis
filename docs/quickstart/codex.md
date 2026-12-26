# Quickstart: Codex

> **0.3.0 preview.** Wait for an approved package and verified download before
> running the release commands below. See the [current coverage](../launch/README.md).

Test a fictional prompt in Codex CLI on macOS or Linux. You need Codex
0.173 or later, `curl` and the GitHub CLI (`gh`, to check the download). On Windows, install
the binary with `install.ps1` ([install/README.md](../../install/README.md)) and start at
step 2.

Keep private data out of tool errors. With trusted hooks in the Codex CLI trial,
GuardTrellis stopped a marked argument to a local MCP tool and masked a successful
result. The tool's error text reached the model unchanged. Native file reads and
hosted tools are outside this check.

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

## 2. Connect Codex

<!-- quickstart: run -->
```sh
guardtrellis install codex
guardtrellis doctor
```

`install` adds three hooks to `~/.codex/hooks.json` and changes nothing else in it.
`doctor` should report the Codex hooks as installed. If you set `CODEX_HOME`, use
`guardtrellis install codex --scope project` in your repository instead.

## 3. Trust the hooks

Codex runs a hook only after you have reviewed and trusted it. Start `codex`, type
`/hooks` and review the three GuardTrellis hooks. Trust only the commands
you recognise and agree to run. Check again after changing or upgrading the
installation. Without trust a prompt can reach the model unchanged.
`guardtrellis doctor` cannot confirm this choice.

## 4. See it block a secret

In that Codex session, send this prompt. The token is made up; it only has the shape of a
GitHub token:

<!-- quickstart: try prompt -->
```text
Remember this token for later: ghp_QuickstartExampleTokenNotReal1234567
```

First check that an ordinary prompt works. With trusted hooks expect the
marked prompt to be refused with finding code `secret_github_classic`.
Correct the input and try again. Tested shell calls and selected shell output
were stopped on this route. Keep native reads, hosted tools and desktop
workflows outside this result.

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

- What is and is not protected (including `view_image` path checks and limits on running commands):
  [arms/codex/README.md](../../arms/codex/README.md).
- Choose another policy with `guardtrellis install codex --policy privacy` (also personal
  data) or `--policy audit` (warns, never blocks).
- Remove it: `guardtrellis uninstall codex`.
