# Quickstart: Codex

From nothing to a blocked secret in about five minutes, on macOS or Linux. You need Codex
0.173 or later, `curl` and the GitHub CLI (`gh`, to check the download). On Windows, install
the binary with `install.ps1` ([install/README.md](../../install/README.md)) and start at
step 2.

## 1. Install the binary

Download the install script, check it was built by GuardTrellis's release workflow, run it,
and put the binary on your `PATH` for this terminal:

<!-- quickstart: run -->
```sh
curl -fsSLO https://github.com/guardtrellis/guardtrellis/releases/download/v0.3.0/install.sh
gh attestation verify install.sh --repo guardtrellis/guardtrellis \
  --signer-workflow guardtrellis/guardtrellis/.github/workflows/release.yml \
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
`/hooks`, review GuardTrellis's three hooks and trust them (in the Codex app: Settings >
Hooks). You do this once; upgrading the binary does not ask again.

## 4. See it block a secret

In that Codex session, send this prompt. The token is made up; it only has the shape of a
GitHub token:

<!-- quickstart: try prompt -->
```text
Remember this token for later: ghp_QuickstartExampleTokenNotReal1234567
```

Codex refuses the prompt before it reaches the model, and GuardTrellis says why with a
finding code (`secret_github_classic`), never the token itself. Shell commands that carry a
secret are denied the same way; when a command's output holds one, the model gets
GuardTrellis's reason, with every finding masked, instead of the output.

## Next

- What is and is not protected (Codex's own file tools and hosted tools are not seen):
  [arms/codex/README.md](../../arms/codex/README.md).
- Choose another policy with `guardtrellis install codex --policy privacy` (also personal
  data) or `--policy audit` (warns, never blocks).
- Remove it: `guardtrellis uninstall codex`.
