# Capturing real hook payloads

The contract tests start from payloads copied out of each host's documentation
(`captured_from.method: "docs-example"`). Real captures replace them; each one moves a row of
`docs/spec/host-capabilities.md` from `docs` to `captured`. About five minutes per host.

Use a throwaway project with no real secrets in it. The hook only records; it never blocks.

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
  "userPromptSubmitted": [{ "bash": "python3 /path/to/repo/tools/capture/capture_hook.py --host copilot --event userPromptSubmitted" }],
  "preToolUse":  [{ "bash": "python3 /path/to/repo/tools/capture/capture_hook.py --host copilot --event preToolUse" }],
  "postToolUse": [{ "bash": "python3 /path/to/repo/tools/capture/capture_hook.py --host copilot --event postToolUse" }]
} }
```

**Cursor**: `.cursor/hooks.json` in the project, one entry per event:

```json
{ "version": 1, "hooks": {
  "beforeSubmitPrompt":   [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeReadFile":       [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeTabFileRead":    [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeShellExecution": [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "beforeMCPExecution":   [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "postToolUse":          [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }],
  "afterShellExecution":  [{ "command": "python3 /path/to/repo/tools/capture/capture_hook.py --host cursor" }]
} }
```

Set `GT_CAPTURE_HOST_VERSION` to the host's version (`claude --version`, `codex --version`,
`copilot --version`, Cursor's About box) before starting it, so captures record it.

## 2. Exercise each event

Send a prompt; ask the agent to read a file, run `ls`, and call one MCP tool; make one
command fail. In Cursor, also let Tab completion read a file.

## 3. Turn captures into fixtures

```sh
python3 tools/capture/to_fixtures.py ~/.guardtrellis-capture
git diff --stat tests/fixtures/hosts
```

Read every new file before committing. Fixtures are a protected path, so the pull request
needs a code owner's approval.
