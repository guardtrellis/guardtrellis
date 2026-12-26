# Capturing real hook payloads

Keep documentation examples (`captured_from.method` of `docs-example`) alongside versioned
client inputs (`capture`). Only the observed event and tool move to `captured` in the
[capability table](../../docs/spec/host-capabilities.md). Enforcing a decision in a
running client needs a separate trial.
For Cursor prompts, shell commands and MCP arguments, use the
[desktop controls](cursor/README.md) with a signed-in, disposable client.
That trial does not require or retain raw hook captures.

Use a disposable profile and project with synthetic content. The capture script records
raw input in `~/.guardtrellis-capture` and lets the action proceed. Keep this directory
outside the checkout. Never capture a working session or real credentials.

## Codex image read on 25 December 2026

The [0.173.0 example](../../tests/fixtures/hosts/codex/captured-0.173.0-PreToolUse__view_image.json)
uses synthetic IDs and paths in a real `PreToolUse` input from macOS arm64. The
[trusted CLI trial](../../e2e/tests/test_real_hosts_codex_user_scope.py) separately
checks the offered tools, two allowed local images and a path denial between them.
Repeat it with the supported client after changes. A payload alone cannot prove a denial.

## Claude Code output check

Run `sdk/.venv/bin/python -I tools/capture/claude_outputs.py` from a clean macOS
checkout with the locked SDK and the supported Claude Code CLI available on PATH.
This is a local diagnostic. It creates disposable homes and projects and uses the
end-to-end suite's loopback model. It supplies no real API key or MCP servers.

The test reads the tool lists offered to the model: with `-p`, with tool search, and in a
terminal, where Claude Code also offers `AskUserQuestion`, `EnterPlanMode` and
`ExitPlanMode`. There the test answers the dialog by taking its first choice. It never
executes a newly discovered name. Each scripted case keeps the live tool response
and gives the installed SDK an invalid input type to force its whole-result
withholding path, once with the tool's output and once without it, as when the event
cannot be read. The observer relays the replacement alone. The recorder checks
the corresponding tool result by call ID. The original coming back after a
deliberately wrong replacement is the negative control.

Four results have no field for the notice: `ToolSearch`, `ReportFindings` and the two
of `ScheduleWakeup`. There the model reads a neutral sentence and the hook's added context
says why. `SendMessage` accepts any shape, so it has no negative control. `WebFetch` fetches
`https://example.com/`. Nothing else leaves the machine.

On 26 December 2026 the 2.1.335 client on macOS arm64 offered 27 callable tools. All 37
cases, covering every tool, passed both ways, and all 36 negative controls showed the
original output. Before that day's fix the SDK's answer had the wrong shape for 17 of the
tools, `Agent`, `WebSearch` and `Read` on a notebook among them, and the model got the
original of a result that should have been withheld.

An untested tool, unmatched response shape, failed replacement or missed control
keeps the report incomplete and exits nonzero. Rerun on client changes and each
30-day evidence cycle. `e2e/tests/test_real_hosts_claude_code_outputs.py` runs the same
cases with the real-host tests, and only a whole pass there, for the build being scored,
lets Claude Code's tool output count as verified. This report never writes scoring
evidence, records raw payloads or certifies unobserved formats.

## Captures from 23 December 2026

The [14 captures](../../tests/fixtures/hosts/) came from real CLIs on macOS arm64.
Each ran in a new home and project against a local recorder with scripted responses.
The model label in the Codex payload belongs to the test setup. The normal turn used
the prompt in the fixture and a shell command that wrote a local marker and printed
sample text. A second Claude Code turn returned a command error and a third read
`control.txt`. The raw inputs passed their event schemas and the packaged CLI accepted
them. The retained examples use synthetic identifiers and paths, fixed timings and
only the sample text from the Copilot output wrapper.

| Version | Retained events | What remains unconfirmed |
| --- | --- | --- |
| Claude Code 2.1.335 | Prompt, pre-read path, pre-shell input, shell success and failure | Other tool responses, optional read ranges, network and MCP tools |
| Codex 0.173.0 | Prompt and both shell events | Patch and MCP tools |
| Copilot CLI 1.0.119 | Prompt, pre-tool and post-tool in both formats | Other tools, the cloud agent and VS Code agent mode |

## Cursor on 25 December 2026

A signed-in 3.34.8 desktop trial on macOS arm64 used a disposable project with three
synthetic files. The observer forwarded each event to the installed project hook and
returned its answer unchanged. It retained the names and types of required fields,
the version match, whether the path was absolute and which fixture matched. The
[fixture](../../tests/fixtures/hosts/cursor/captured-3.34.8-preToolUse.json) uses
synthetic IDs and a normalized absolute path. Other Cursor events remain examples.

| Direct `Read` in order | `preToolUse` | Later events |
| --- | --- | --- |
| Ordinary text file | Allow | `beforeReadFile` and `postToolUse` |
| Synthetic `.tfvars.json` file outside the ignore patterns | Deny | `postToolUseFailure` with `permission_denied` only |
| Second ordinary text file | Allow | `beforeReadFile` and `postToolUse` |

This shows what the file tool did. It cannot establish what the editor indexed,
what reached the provider, or how attachments, Tab and other tools behave.
The fixture checks the input contract only and earns no real-host credit.

## 1. Point each host at the capture script

Replace `/path/to/repo` with your checkout. Remove the entries afterwards.

**Claude Code**: in the throwaway project, `.claude/settings.local.json`:

```json
{ "hooks": {
  "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host claude-code" }] }],
  "PreToolUse":       [{ "matcher": "*", "hooks": [{ "type": "command", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host claude-code" }] }],
  "PostToolUse":      [{ "matcher": "*", "hooks": [{ "type": "command", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host claude-code" }] }],
  "PostToolUseFailure": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host claude-code" }] }]
} }
```

**Codex**: `.codex/hooks.json` in the project, then trust the hooks with `/hooks`:

```json
{ "hooks": {
  "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host codex" }] }],
  "PreToolUse":  [{ "matcher": "*", "hooks": [{ "type": "command", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host codex" }] }],
  "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host codex" }] }]
} }
```

**Copilot CLI**: `.github/hooks/capture.json` in the project:

```json
{ "version": 1, "hooks": {
  "userPromptSubmitted": [{ "type": "command", "bash": "python3 /path/to/repo/tools/capture/capture_hook.py --host copilot --event userPromptSubmitted" }],
  "preToolUse":  [{ "type": "command", "bash": "python3 /path/to/repo/tools/capture/capture_hook.py --host copilot --event preToolUse" }],
  "postToolUse": [{ "type": "command", "bash": "python3 /path/to/repo/tools/capture/capture_hook.py --host copilot --event postToolUse" }]
} }
```

Use a second profile to try the [alternate keys](https://docs.github.com/en/copilot/reference/hooks-reference).
Change only the three JSON keys to `UserPromptSubmit`, `PreToolUse` and `PostToolUse`,
respectively. Keep each `--event` argument in camelCase. The CLI sent snake_case fields
in this configuration and a string timestamp in place of the numeric timestamp.
The captures above used user-level configuration in each temporary home.

**Cursor**: `.cursor/hooks.json` in the project, one entry per event:

```json
{ "version": 1, "hooks": {
  "beforeSubmitPrompt":   [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "preToolUse":           [{ "matcher": "Read", "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeReadFile":       [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeTabFileRead":    [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeShellExecution": [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeMCPExecution":   [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "postToolUse":          [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "afterShellExecution":  [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }]
} }
```

Set `GT_CAPTURE_HOST_VERSION` to the numeric version from `claude --version`, `codex --version`,
`copilot --version` or Cursor's About box before starting it. You can also append
`--version 1.0.119` to a capture command, substituting the actual version.

## 2. Exercise each event

Send a synthetic prompt. Ask the agent to read a test file, run `ls` and call a local
test MCP tool. Make one command fail. In Cursor, also let Tab completion read a file.

## 3. Turn captures into fixtures

Review a staging directory first. Run this from the repository root with the same
disposable home used for capture.

```sh
stage="$(mktemp -d)"
python3 tools/capture/to_fixtures.py ~/.guardtrellis-capture --repo "$stage"
find "$stage/tests/fixtures/hosts" -name '*.json'
```

The converter keeps repeated events as numbered files, marks the Copilot snake_case
variant, and maps Claude Code pre-read inputs to `PreToolUse:Read`. Missing versions,
truncation and unparsed input require a fresh capture. Check for private paths outside
the home, embedded identifiers, URLs, commands, file contents and nested output. The
converter cannot anonymise arbitrary text. Normalize timings and identifiers, retain
field types, and copy only reviewed examples to `tests/fixtures/hosts/<host>/`.

Run the schema, hook and binary checks from the repository root with a development
environment that has the SDK and test dependencies installed.

```sh
python -m pytest -q sdk/tests/contracts/test_spec_contracts.py tests/conformance
python tests/conformance/run.py --binary /path/to/guardtrellis
```

Each retained fixture gets an ordinary input, a policy decision and an audit check.
Update the test baseline with the measured collection count. The pull request needs
a code owner's approval for these protected paths.
