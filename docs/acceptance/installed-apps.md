# Installed-app acceptance: Claude Code and VS Code

What each installed-app case checks, how to run it on a laptop (automatically and by hand),
and what you should see. Every token and address below is made up; it only has the shape of
a real one.

## Claude Code

The automated cases are in `e2e/tests/test_real_hosts.py` (the E2E suite's real-host tier).
They run the real Claude Code CLI (pinned at 2.1.335 in `e2e/host-clis`) with GuardTrellis
added by `guardtrellis install claude-code`, against the suite's loopback recorder, which
plays the model. No API key or real model call is needed. Each case first runs a harmless
control along the same path, and the result is written to
`e2e/evidence/claude-code-install-<date>-<os>.json`.

| Case | Test | What it does | Expected |
| --- | --- | --- | --- |
| A harmless prompt arrives | The control of `test_claude_code_privacy_prompt_never_reaches_the_model` | Sends a plain prompt | It reaches the model as typed, with no GuardTrellis notice |
| A privacy prompt does not arrive | `test_claude_code_privacy_prompt_never_reaches_the_model` | Installs with `--policy privacy`, then sends a prompt with an email address | No part of the address reaches the model. Claude Code shows `GuardTrellis blocked this prompt: it contains pii_email (1). ...` |
| A successful tool result | `test_claude_code_tool_results_match_the_documented_behaviour[success]` | Bash runs `cat notes.txt`, a file with a harmless line and a GitHub token | The model sees the harmless line, `[SECRET]` in place of the token, and `GuardTrellis redacted this tool output (secret_github_classic (1)).` A harmless result arrives unchanged, with no notice |
| A failed tool result | `test_claude_code_tool_results_match_the_documented_behaviour[failure]` | Bash runs `cat notes.txt; exit 3` | This is a documented gap ([decision-table.md](../spec/decision-table.md)): `PostToolUseFailure` can only add context, so the error text, token included, reaches the model with `GuardTrellis warning: the failed tool's error text contains secret_github_classic (1). ...`. A harmless failure arrives with no notice |

The other cases in the same file (a secret in a prompt, a tool call carrying a secret, Read and
Bash output, a `.env` read) run alongside these.

### Run them on a laptop

From the repository root, on Linux x64, as root so every run is confined (as CI does):

```sh
(cd sdk && uv sync --frozen)
(cd e2e/host-clis && npm ci --ignore-scripts)
export PATH="$PWD/e2e/host-clis/node_modules/@anthropic-ai/claude-code-linux-x64:$PATH"
sudo --preserve-env=PATH env GT_E2E_REQUIRE_CONFINE=1 \
  uv run --frozen --project sdk python e2e/run.py --tier real-hosts \
  --binary "$PWD/sdk/.venv/bin/guardtrellis" -k "test_real_hosts.py and claude_code"
```

On macOS, or without root, leave out `sudo` and `GT_E2E_REQUIRE_CONFINE=1` and use the
`claude` already on your `PATH`. The run is then unconfined, which is best effort (see
[e2e/README.md](../../e2e/README.md)). Expected: every test passes, and each entry in the
evidence file reads `"status": "pass", "control": "pass"`. If git refuses the checkout
when run as root, add it to root's safe directories first, as CI does
(`sudo git config --system --add safe.directory "$PWD"`).

### By hand, with the real model

This needs your own Claude Code login. Work in a scratch folder.

1. Run `guardtrellis install claude-code --policy privacy`, then `guardtrellis doctor`, then start
   a new `claude` session.
2. **Harmless prompt.** Send `Say hello in one short sentence.` You get a normal answer, and
   GuardTrellis shows nothing.
3. **Privacy prompt.** Send `Please write to mira.example@example.org about the release.`
   Claude Code shows `GuardTrellis blocked this prompt: it contains pii_email (1). ...` and the
   model never answers it. Under the default policy, the same prompt goes through with a
   GuardTrellis warning instead.
4. **Successful tool result.** Create `notes.txt` with two lines: `Harmless line.` and
   `GITHUB_TOKEN=ghp_QuickstartExampleTokenNotReal1234567`. Send
   ``Run `cat notes.txt` with Bash and quote its output exactly.`` Claude quotes
   `Harmless line.` and `GITHUB_TOKEN=[SECRET]`, never the token.
5. **Failed tool result.** Send ``Run `cat notes.txt; exit 3` with Bash and tell me what the
   error said.`` Claude Code shows `GuardTrellis warning: the failed tool's error text contains
   secret_github_classic (1). ...`. The model received the error text, token included. This is
   the documented gap, and the model may repeat the token.
6. Run `guardtrellis install claude-code` to go back to the default policy, or
   `guardtrellis uninstall claude-code` to remove GuardTrellis.

## VS Code

The automated cases are desktop tests in `arms/vscode/test/host.cjs`. They use
`@vscode/test-electron` to run the real extension in real VS Code, with the real binary.
`.github/workflows/vscode.yml` runs them on all five platform targets: against the installed
VSIX (`npm run test:package`) and in the development host (`npm run test:host`; on Linux also
with the minimum VS Code version, 1.100.0). They cannot run in the agents' sandbox, where the VS Code
download is blocked.

Each case starts with a selection and **GuardTrellis: Prepare Checked Draft** (the Privacy
policy).

| Case | Selection | Expected |
| --- | --- | --- |
| A complete check | `Ship it. Contact mira@example.org.` | The review tab shows `Ship it. Contact [PII].` The clipboard is untouched until **Copy Checked Draft**, which then puts exactly the checked draft on it. The source is unchanged |
| Incomplete: past the finding cap | 257 email addresses | No review text: the earlier review is emptied and closed. Nothing to copy, even with the old review focused again. The source and the clipboard are unchanged. The error names `finding_limit_exceeded` (`over_cap` on builds before PR #148's A12 fix) |
| Incomplete: partial coverage | 261 lines of base64 (more than the encoded pass decodes) | The same as above. The error names `coverage_partial_encoded` |
| Incomplete: past the text limit | 100,001 characters | The same as above, with `text_limit_exceeded` (an older case) |

### Run them on a laptop

From the repository root (on Windows, the binary is `sdk\.venv\Scripts\guardtrellis.exe`):

```sh
(cd sdk && uv sync --frozen)
cd arms/vscode
npm ci --ignore-scripts
GUARDTRELLIS_TEST_BINARY="$(cd ../../sdk && pwd)/.venv/bin/guardtrellis" npm run test:host
```

This downloads VS Code 1.148.0 into `.vscode-test/`. On Linux without a display, run it as
`xvfb-run -a npm run test:host`. Expected: exit 0 and a `PASS` line for each case, including
`a complete check shows the checked draft and Copy puts exactly it on the clipboard` and
`an incomplete check (past the finding cap) ...` / `(partial coverage) ...`.

### By hand

Install the VSIX as in [quickstart/vscode.md](../quickstart/vscode.md), then open and trust a
folder.

1. **Complete check.** In a new file, type `Ship it. Contact mira@example.org.`, select it and
   run **GuardTrellis: Prepare Checked Draft**. A `Checked Draft.txt` tab shows
   `Ship it. Contact [PII].`, and your clipboard is unchanged. With that tab focused, run
   **GuardTrellis: Copy Checked Draft**. Pasting now gives `Ship it. Contact [PII].`
2. **Past the finding cap.** Copy something harmless to the clipboard first. Then put 257
   addresses in a new file with
   `node -e "console.log(Array.from({length: 257}, (_, i) => 'p' + i + '@example.org').join(' '))"`,
   select all and run **Prepare Checked Draft**. VS Code shows `GuardTrellis could not complete
   the policy check (...). No draft was prepared.` There is no `Checked Draft.txt` tab (the one
   from step 1 is gone), and **Copy Checked Draft** is not offered or copies nothing. Pasting
   gives what you copied before, and the file is unchanged.
3. **Partial coverage.** Do the same with the output of
   `node -e "for (let i = 0; i < 261; i++) console.log('note: ' + Buffer.from('release notes ' + String(i).padStart(12, 'q')).toString('base64'))"`.
   You see the same result, and the message names `coverage_partial_encoded`.
