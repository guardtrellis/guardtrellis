# Quickstart: Cursor

> **0.3.0 preview.** Test direct hooks and the plugin separately. Wait for
> an approved package and a verified download before running these commands. See the [current coverage](../launch/README.md).

Test a fictional prompt on macOS or Linux. You need Cursor,
`curl` and the GitHub CLI (`gh`, to check the download). On Windows, install the binary with
`install.ps1` ([install/README.md](../../install/README.md)) and start at step 2.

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

## 2. Connect Cursor

<!-- quickstart: run -->
```sh
guardtrellis install cursor
guardtrellis doctor
```

`install` adds GuardTrellis's hooks to `~/.cursor/hooks.json` and changes nothing else in
it. `doctor` should report the Cursor hooks as installed. Restart Cursor so it loads them.

## 3. See it block a secret

Open Cursor's agent chat and send this prompt. The token is made up; it only has the shape
of a GitHub token:

<!-- quickstart: try prompt -->
```text
Remember this token for later: ghp_QuickstartExampleTokenNotReal1234567
```

First verify a harmless prompt. In the marked example the hook should request
denial with finding code `secret_github_classic`. Confirm the result in the
installed client. A hook decision alone cannot tell you what reached the
model. Use separate controls for shell and MCP calls.

Cursor's hooks can mask secrets only in MCP tools' output; the output of shell commands and
Cursor's own tools reaches the model with the finding codes added as context. The `Read`
hook checks sensitive paths before the read. Cursor can still ignore a content denial,
and attachments and Tab may miss the early check. Keep secrets out of files the agent reads, and
see [known limits](../security-model.md#limit-cursor-shell-output) and
[arms/cursor/README.md](../../arms/cursor/README.md).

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

- The plugin route and what is and is not protected: [arms/cursor/README.md](../../arms/cursor/README.md).
- Choose another policy with `guardtrellis install cursor --policy privacy` (also personal
  data) or `--policy audit` (warns, never blocks).
- Remove it: `guardtrellis uninstall cursor`.
