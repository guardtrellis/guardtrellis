# GuardTrellis for VS Code

Check a selection or the active file locally before sharing it. GuardTrellis can mask supported personal details, block selected secret signatures, flag invisible characters, and validate JSON or named tool arguments. Prepare a read-only checked draft for review, or run a specific policy and inspect the findings. You choose when to copy a draft and where to share it.

This pre-release runs in **desktop VS Code in a trusted local workspace**. Every check runs on your computer in the `guardtrellis` binary, which the platform-specific extension carries inside it; it needs no account, provider key, Python or network connection. See the [GuardTrellis SDK](https://github.com/guardtrellis/guardtrellis/tree/v0.2.1) for the underlying checks.

## Install

Install the GuardTrellis extension built for your platform (Linux x64 or Arm64, macOS Apple silicon or Intel, Windows x64). It includes the `guardtrellis` binary and works without further setup. Run **GuardTrellis: Check Setup** from the Command Palette: it checks a fixed fictional draft and names the binary and version it used.

If your installation has no bundled binary (a build from source, or a platform without a build), install the `guardtrellis` command separately, then set `guardtrellis.binaryPath` in your **User** Settings to the absolute path of the executable, such as `/home/alex/.local/share/guardtrellis/bin/guardtrellis` or `C:\Users\Alex\AppData\Local\Programs\GuardTrellis\current\guardtrellis.exe`. The extension never looks for the binary on `PATH` or in your workspace, and refuses a configured path inside an open workspace folder, so a repository cannot substitute its own program. The binary must speak editor protocol 1: `guardtrellis version --json` lists it under `protocols`.

## Automatic checks

While you edit, GuardTrellis checks open files about half a second after you stop typing and when you save. Findings appear in the **Problems** panel by finding code and location, never with the matched text. Automatic checks report supported secrets by default.

| User setting | Default | Effect |
| --- | --- | --- |
| `guardtrellis.autoCheck.enabled` | `true` | Turn automatic checks on or off. |
| `guardtrellis.autoCheck.policy` | `secrets` | `privacy` also reports supported personal details. |
| `guardtrellis.autoCheck.maxFileSize` | `1000000` | Files larger than this many UTF-8 bytes are skipped. |

Only local files and untitled editors are checked. A newer edit cancels a check that is still running, and at most two checks run at once. These settings, like the binary path, are read from User Settings only, so a workspace cannot turn the checks off or point them elsewhere.

## Set up GitHub Copilot hooks

Run **GuardTrellis: Set Up GitHub Copilot Hooks** in a project folder. GuardTrellis first shows what `guardtrellis install copilot --scope project` would write to `.github/hooks/guardtrellis.json`, without other values from your configuration, and applies it only after you confirm. If the project changes between the preview and your confirmation, nothing is written and you can review again. The hook file names this computer's `guardtrellis` binary by its absolute path. With the bundled binary that path includes the extension's version, so run the command again after the extension updates: until then GitHub Copilot cannot start the old binary and denies tool calls. Commit the file only if your collaborators use the same path.

## Prepare and review a draft

1. Make one nonempty selection in the active editor. For an example, try `Email mira@example.org or call +12025550123.`
2. Run **GuardTrellis: Prepare Checked Draft**. You can cancel while the check runs.
3. Review the result in the read-only draft. The example becomes `Email [PII] or call [PII].` A selection with no configured matches opens unchanged. A recognized secret or a failed check withholds the draft and shows a status message.
4. With the draft active, run **GuardTrellis: Copy Checked Draft**, then paste it in your chosen destination. Run **GuardTrellis: Discard Checked Draft** or close the preview to clear it. Editing the source or starting another check also invalidates the previous draft.

## Run a policy check

1. Select one range and run **GuardTrellis: Check Selection with Policy**, or open a local file, run **GuardTrellis: Check Active File**, and confirm that you want to check its entire editor buffer. Both commands use the current text, including unsaved edits.
2. Choose the stage that describes the text, such as input for a prompt, output for a response, retrieval for retrieved material, or tool for arguments. Select a policy and any additional checks when prompted.
3. Read the result and run **GuardTrellis: Show Findings** for the latest decision, finding codes, counts, and source locations where available. Choose a finding with a location to move the editor caret there. A blocked or failed check withholds the draft. Review an accepted draft and any warnings before copying it.

| Policy | Behavior |
| --- | --- |
| Privacy | Blocks supported secrets, then masks supported ASCII email addresses, international phone numbers, and hyphenated US Social Security number shapes. |
| Secrets | Blocks supported secret signatures. Text that passes stays unchanged. |
| Audit | Checks secrets and reports supported invisible Unicode control and format characters as warnings. Audit leaves the checked text unchanged. |
| JSON Validation | Checks secrets and validates strict JSON. Set a constrained Draft 2020-12 schema in `guardtrellis.jsonSchema`, or leave it unset for the syntax check. |
| Tool Validation | Available for the **Tool** stage. Checks the proposed tool name against `guardtrellis.toolName` and validates the selected arguments against `guardtrellis.toolSchema`. Tool execution and authorization take place outside this workflow. |

In **Optional Checks**, **Formatted phone numbers** extends Privacy to supported international numbers such as `+1 (202) 555-0123`. **Connection strings** checks for supported password-bearing PostgreSQL or MongoDB URIs. **Stripe-shaped keys** checks selected Stripe secret or restricted account-key shapes. **Custom blocked literals** takes a JSON array such as `["INTERNAL ONLY", "DRAFT EXAMPLE"]`. Each entry is a case-sensitive substring. Enter up to 128 nonempty strings of at most 1,024 Unicode code points each. These entries apply to the current check.

The limit for text checks is 100,000 Unicode code points and 400,000 UTF-8 bytes. Select a smaller passage if a selection or file exceeds either limit. The active-file command checks one open file. Run another check for each file you want to inspect.

### Validate structured text

Set schemas in VS Code **User** Settings. Add these entries to your User Settings JSON to try a simple output schema and a named tool-argument schema.

```json
{
  "guardtrellis.jsonSchema": {
    "type": "object",
    "properties": { "summary": { "type": "string" } },
    "required": ["summary"],
    "additionalProperties": false
  },
  "guardtrellis.toolName": "search_notes",
  "guardtrellis.toolSchema": {
    "type": "object",
    "properties": { "topic": { "type": "string", "maxLength": 100 } },
    "required": ["topic"],
    "additionalProperties": false
  }
}
```

- **JSON Validation**. Select `{"summary":"The workshop starts Friday."}`, choose the **Output** stage, and run **JSON Validation**. Changing `summary` to a number blocks against the example schema.
- **Tool Validation**. Select the arguments object `{"topic":"workshop schedule"}`, choose the **Tool** stage, and enter `search_notes` when asked for the proposed tool name. Try a different name to see it blocked even with valid arguments. A wrapper containing `name` and `arguments` fails this example schema.

The SDK accepts local fragment references, such as `#/$defs/summary`, and constrains schema work. Regular-expression keywords `pattern` and `patternProperties` are unsupported. The `format` keyword is an annotation. JSON checks reject duplicate keys, malformed syntax, and surrounding Markdown fences. Use schemas you control. [SDK schema contract](https://github.com/guardtrellis/guardtrellis/blob/v0.2.1/docs/api.md#json-and-tool-calls)

## Coverage and limits

- The default secret checks cover selected GitHub token, AWS access-key ID, and PEM private-key signatures. The connection-URI and Stripe options add specific patterns when enabled. Passwords, generic bearer tokens, and many vendor-specific formats can still pass. Privacy masks supported shapes and can miss names, addresses, obfuscated text, and unsupported phone formats. Secret and literal checks inspect the text as written, including in JSON, so escapes or encodings can hide a match. [SDK limitations](https://github.com/guardtrellis/guardtrellis/blob/v0.2.1/docs/limitations.md)
- Invisible-character warnings can flag characters needed for legitimate writing or emoji. A schema-valid payload can still contain unsafe values or requests. Review content in context and apply the permissions required by the destination.
- Automatic checks cover open local files; the draft commands cover the editor text you submit. Chat, completions, attachments, terminal input, and other extensions operate independently unless you set up agent hooks, such as the GitHub Copilot hooks above.
- The draft and policy commands check up to 100,000 Unicode code points and 400,000 UTF-8 bytes at a time. Automatic checks split larger files, up to their size limit, into overlapping parts.
- Browser VS Code, Restricted Mode, and remote workspaces such as SSH, WSL, and Dev Containers are outside this release's support.

## Privacy and support

The checked text, transient literals, and findings stay on your computer: the extension passes them to the local `guardtrellis` binary on standard input and makes no network connection. Other extensions may be able to read a draft while its preview is open. After copying, the draft is subject to your system clipboard history and sync. The extension includes `PRIVACY.md` and `SUPPORT.md` in its installation folder.

Report problems using a fictional selection and the message from **GuardTrellis: Check Setup** or the failed command. [Email GuardTrellis support](mailto:sahil.mathur2504@gmail.com?subject=GuardTrellis%20for%20VS%20Code%20support)
