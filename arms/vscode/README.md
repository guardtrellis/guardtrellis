# GuardTrellis for VS Code

Keep secrets and personal details out of what you and your AI agents share. GuardTrellis checks your open files as you work and lists what it finds in the Problems panel, prepares checked drafts of a selection or a file for you to review before you share them, and sets up GitHub Copilot hooks that check the agent's tool calls and tool output.

This pre-release runs in **desktop VS Code in a trusted local workspace**. Every check runs on your computer in the `guardtrellis` binary, which the platform-specific extension carries inside it. It needs no account, provider key, Python or network connection.

## Install

Install the GuardTrellis extension built for your platform (Linux x64 or Arm64, macOS Apple silicon or Intel, Windows x64). It includes the `guardtrellis` binary and, before using it, checks every file of it against the build manifest it was built with.

Agent hooks need the binary at a path that survives extension updates: the stable path the GuardTrellis install scripts use, `~/.local/share/guardtrellis/bin/guardtrellis` (or under `$XDG_DATA_HOME`) on macOS and Linux and `%LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe` on Windows. The first time the extension starts, it asks once whether it may place a verified copy of its binary there (**Allow** or **Not now**); after you allow it, it updates that copy when the extension updates. If you choose **Not now**, nothing is written, and setting up hooks asks again. The extension manages the stable path only when it is empty or holds a copy the extension placed: a GuardTrellis you installed another way (the install script) is used as it is and never replaced, and a newer copy is never downgraded.

Run **GuardTrellis: Check Setup** to check a fixed fictional draft and see which binary and version it used. **GuardTrellis: Show Setup Report** shows what `guardtrellis doctor` reports. The status bar shows whether GuardTrellis is checking: a missing or broken binary stays shown there, and in the Problems panel, until it is fixed.

A development build of the extension (from source) has no bundled binary. Install the `guardtrellis` command with the GuardTrellis install script, then set `guardtrellis.binaryPath` in your **User** Settings to its absolute path, such as `/home/alex/.local/share/guardtrellis/bin/guardtrellis` or `C:\Users\Alex\AppData\Local\Programs\GuardTrellis\current\guardtrellis.exe`. The setting is used only when there is no bundled binary. The extension never looks for the binary on `PATH` or in your workspace, and refuses a configured path inside an open workspace folder, so a repository cannot substitute its own program. On Windows the path must name the `.exe` itself. The binary must speak editor protocol 1: `guardtrellis version --json` lists it under `protocols`.

## Automatic checks

GuardTrellis checks each open file about half a second after you stop typing, and when you save. It sends the whole file to the binary and lists the answer in the **Problems** panel by finding code, at the start of each finding, never with the matched text. Automatic checks report supported secrets by default. Each file is checked as hooks check a file an agent reads, with your GuardTrellis configuration and, in a trusted workspace, the repository's `.guardtrellis.toml`; inline `guardtrellis: ignore[...]` markers never hide a finding from these checks.

A file GuardTrellis did not check says so in the Problems panel: one larger than the size limit, one the binary could not check, and every file while the binary is missing.

| User setting | Default | Effect |
| --- | --- | --- |
| `guardtrellis.autoCheck.enabled` | `true` | Turn automatic checks on or off. |
| `guardtrellis.autoCheck.policy` | `secrets` | `privacy` also reports supported personal details. |
| `guardtrellis.autoCheck.maxFileSize` | `400000` | Files larger than this many UTF-8 bytes are not checked, and say so. Files over 100,000 characters or 400,000 bytes, the most a check takes, never are. |

Only local files and untitled editors are checked, and only in a trusted workspace. A newer edit cancels a check that is still running, and at most two checks run at once. These settings, like the binary path, are read from User Settings only, so a workspace cannot turn the checks off or point them elsewhere.

## GitHub Copilot hooks

Choose one route. Use personal setup for the local Copilot CLI. The cloud agent needs the shared repository file and a separate [runner setup](https://github.com/guardtrellis/guardtrellis/blob/main/arms/copilot/README.md). Neither route establishes coverage of VS Code agent mode, chat or completions. Running the same setup again with unchanged settings should report that the hooks are already set up, without a second edit.

**GuardTrellis: Set Up GitHub Copilot Hooks** adds GuardTrellis's hooks to your own Copilot configuration (`~/.copilot/hooks/guardtrellis.json`). GuardTrellis first shows the change as a diff, from `guardtrellis install copilot --scope user --dry-run`, and applies it only after you confirm. If the file changes between the preview and your confirmation, nothing is written and you can review again. The hooks run the policy in `guardtrellis.hooks.policy` (`agent-default` unless you choose another), which the extension always passes explicitly; it never keeps a policy from an existing hook file.

**GuardTrellis: Set Up Shared GitHub Copilot Hooks for This Repository** writes `.github/hooks/guardtrellis.json`, a file you commit and that every collaborator and the Copilot cloud agent then load. Use it only when they all have GuardTrellis installed at its default location by the install script (`install.sh`, `install.ps1`) or this extension: Homebrew, the macOS package, Scoop and winget install elsewhere, and Copilot denies those users' tool calls. The shared file names the stable path as each person's shell expands it (`$XDG_DATA_HOME/...`, or `$HOME/.local/share/...` without it, and `$env:LOCALAPPDATA\...`), never your user name or a path on your computer, and refuses to run when that location is not an absolute path. Run it from the repository's root folder.

What Copilot hooks cannot do: they cannot stop a prompt, only replace what the model receives; a machine that stops the hook's shell, or stalls for 30 seconds, lets the prompt or tool call through; a failed tool's error text reaches the agent unchecked; a replaced tool result is always reported to the agent as a success, and GuardTrellis's warnings reach the agent as added context. Text inside images is not scanned.

**GuardTrellis: Remove Hooks** removes either set, after the same preview and confirmation.

### Uninstalling

Uninstalling the extension leaves the hooks and the stable binary in place and working, so Copilot does not start denying tool calls. To remove them as well, first run **GuardTrellis: Remove Hooks** (or `guardtrellis uninstall copilot --scope user` with the stable binary), and remove the shared file from any repository where you set it up. Then delete the GuardTrellis folder: `~/.local/share/guardtrellis` (or `$XDG_DATA_HOME/guardtrellis`) on macOS and Linux, `%LOCALAPPDATA%\Programs\GuardTrellis` on Windows.

## Prepare and review a draft

1. Make one nonempty selection in the active editor. For an example, try `Email the team or call the front desk.`
2. Run **GuardTrellis: Prepare Checked Draft**. You can cancel while the check runs.
3. Review the result in the read-only draft. A draft is judged as hooks judge tool output: the text is masked before it leaves the editor. With the default Privacy policy, `Email mira@example.org` becomes `Email [PII]`, a recognized secret becomes `[SECRET]`, and invisible control characters are removed. A selection with no findings opens unchanged; a failed check withholds the draft and shows a status message.
4. With the draft active, run **GuardTrellis: Copy Checked Draft**, then paste it in your chosen destination. Run **GuardTrellis: Discard Checked Draft** or close the preview to clear it. Editing the source or starting another check also invalidates the previous draft.

## Run a policy check

1. Select one range and run **GuardTrellis: Check Selection with Policy**, or open a local file, run **GuardTrellis: Check Active File**, and confirm that you want to check its entire editor buffer. Both commands use the current text, including unsaved edits.
2. Choose the stage that describes the text: **Input** is a draft you are about to send and comes back masked; **Output**, **Retrieval** and **Tool** text is checked as content an agent reads, where findings are blocked rather than masked. Select a policy and any additional checks when prompted.
3. Read the result and run **GuardTrellis: Show Findings** for the latest decision, finding codes, counts, and source locations where available. Choose a finding with a location to move the editor caret there. A blocked or failed check withholds the draft. Review an accepted draft and any warnings before copying it.

| Policy | Behavior |
| --- | --- |
| Privacy | In a draft (Input), masks supported secrets and personal details and removes supported invisible Unicode control and format characters; in other text, blocks secrets and personal details and reports invisible characters as warnings. |
| Secrets | In a draft (Input), masks supported secrets; in other text, blocks them. Text without findings stays unchanged. |
| Audit | Reports everything it finds, secrets included, as warnings, and leaves the checked text unchanged. |
| JSON Validation | Checks secrets and validates strict JSON. Set a constrained Draft 2020-12 schema in `guardtrellis.jsonSchema`, or leave it unset for the syntax check. |
| Tool Validation | Available for the **Tool** stage. Checks the proposed tool name against `guardtrellis.toolName` and validates the selected arguments against `guardtrellis.toolSchema`. Tool execution and authorization take place outside this workflow. |

Each policy is the hooks' policy of that name, with your GuardTrellis configuration (allowlist, inline suppressions, managed minimum policy) and, in a trusted workspace, the repository's `.guardtrellis.toml` applied as for hooks.

In **Optional Checks**, **Formatted phone numbers** extends Privacy to supported formatted numbers such as `+1 (202) 555-0123`. Connection strings with credentials and Stripe-shaped keys are always checked, as for hooks. **Custom blocked literals** takes a JSON array such as `["INTERNAL ONLY", "DRAFT EXAMPLE"]`. Each entry is a case-sensitive substring. Enter up to 128 nonempty strings of at most 1,024 Unicode code points each. These entries apply to the current check.

The binary checks a selection or file of up to 100,000 characters and 400,000 UTF-8 bytes; past either limit it answers that the text was not checked and no draft is prepared, so select a smaller passage. A check that could not finish (more findings than it reports, or an encoded-content pass that ran out of budget) prepares no draft either and names why; any checked draft already shown is cleared, while your source text and clipboard stay as they were.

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

The SDK accepts local fragment references, such as `#/$defs/summary`, and constrains schema work. Regular-expression keywords `pattern` and `patternProperties` are unsupported. The `format` keyword is an annotation. JSON checks reject duplicate keys, malformed syntax, and surrounding Markdown fences. Use schemas you control. See `sdk/docs/api.md` in the GuardTrellis repository for the schema contract.

## Coverage and limits

- What the bundled binary detects, and what it misses, is described for its version by the GuardTrellis SDK documentation: the detector catalogue (`sdk/docs/detector_catalogue.md`) and limitations (`sdk/docs/limitations.md`) in [the GuardTrellis repository](https://github.com/guardtrellis/guardtrellis/tree/main/sdk/docs) at the matching release. Secret and literal checks inspect the text as written, so escapes or encodings can hide a match.
- Invisible-character warnings can flag characters needed for legitimate writing or emoji. A schema-valid payload can still contain unsafe values or requests. Review content in context and apply the permissions required by the destination.
- Automatic checks cover open local files; the draft commands cover the editor text you submit. Chat, completions, attachments, terminal input, and other extensions operate independently unless you set up agent hooks, such as the GitHub Copilot hooks above, with the limits listed there.
- Browser VS Code, Restricted Mode, and remote workspaces such as SSH, WSL, and Dev Containers are outside this release's support.

## Privacy and support

The checked text, transient literals, and findings stay on your computer. The extension passes them to the local `guardtrellis` binary on standard input and makes no network connection. Other extensions may be able to read a draft while its preview is open. After copying, the draft is subject to your system clipboard history and sync.

The installation folder includes `PRIVACY.md`, `SUPPORT.md` and `ThirdPartyNotices.txt`. The notices include licence texts or references for the bundled software. On Windows, the Microsoft Visual C++ runtime notice links to the applicable terms.

Report problems on [the GuardTrellis issue tracker](https://github.com/guardtrellis/guardtrellis/issues). Use a fictional selection and the message from **GuardTrellis: Check Setup** or the failed command, with private details removed. [Report vulnerabilities privately](https://github.com/guardtrellis/guardtrellis/security/advisories/new).

## Release checklist

The extension ID is `guardtrellis.guardtrellis-vscode`. VS Code treats different IDs as separate extensions. If you installed a development VSIX with a different publisher, disable or uninstall that copy in the same profile before testing this one.

- [x] **Publisher ID.** The Visual Studio Marketplace publisher, Open VSX namespace and `publisher` in `package.json` all use `guardtrellis`.
- [x] **Support.** The manifest links to the repository and GitHub Issues. Security reports go through the private form above.
- [x] **Store access.** Both stores showed owner access on 24 December 2026. Open VSX showed a [verified namespace](https://open-vsx.org/namespace/guardtrellis) and a signed publisher agreement. Recheck access before submission.
- [ ] **Publishing credentials.** Configure and verify each store's publishing access in a protected release workflow before submission.
- [ ] **Signing.** macOS signing and notarization, and Windows signing, of the bundled binary, so that it runs when started from the extension folder. Signing changes the executables, so the release writes the build manifest again after signing (`build.py --skip-build --no-smoke`) and publishes, attests and bundles that one.
- [x] **Windows VSIX fix provenance.** The maintainer confirmed that the CLI launch and file path changes recorded in `docs/provenance.md` cover the entire fix.
- [ ] **Third-party notices.** Review `NOTICE` and the generated `ThirdPartyNotices.txt`, including the native libraries (`packaging/sbom/licenses/`; the MSVC runtime's terms are given by reference).
- [ ] **Release VSIXs** are built from the attested release archives (`build_platform_vsix.py --release-dir`), never from CI's test builds.
