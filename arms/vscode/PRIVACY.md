# Privacy

GuardTrellis passes the editor selection or active file text you submit on local standard input to the `guardtrellis` binary on your computer: the one bundled with the extension, or the one you set in `guardtrellis.binaryPath`. With automatic checks on (the default), it also passes the text of open local files and untitled editors, up to the size limit, after changes and saves. The check receives the selected policy, its options, and any required settings. **Prepare Checked Draft** uses the default privacy policy, and **Check Setup** uses fictional text. The extension checks an entire editor buffer only after you confirm **Check Active File**.

JSON and tool schemas and the allowed tool name come from VS Code User Settings. Keep those settings suitable for your editor's settings and sync configuration. The proposed tool name and optional blocked literals apply to the current check. The findings summary retains static categories, counts, and source locations when available. Automatic checks list finding codes and locations in the Problems panel, never the matched text. Findings locations can indicate where sensitive material occurs. Share reviewed summaries only.

The extension keeps one accepted draft in memory and opens it as a read-only VS Code virtual document. Other installed extensions or local tools with access to VS Code may be able to read that document while it is open. Each new check, source edit, discard, or preview close invalidates the current draft. This workflow does not provide secure erasure of process memory.

When you explicitly copy the draft, GuardTrellis writes it to the system clipboard. Any active clipboard history, clipboard sync, or other application with clipboard access can handle the copied text. The destination you paste into has its own privacy and retention practices.

The extension's checks run offline: neither the extension nor the binary makes a network connection to check text. It has no extension telemetry, draft history, payload files, or content logging. VS Code and other installed software have separate telemetry and data handling.

On start-up, the extension copies its bundled binary to the stable path the GuardTrellis install scripts use (`~/.local/share/guardtrellis`, or `%LOCALAPPDATA%\Programs\GuardTrellis` on Windows) and runs `guardtrellis doctor`, which reads your agent hosts' hook configuration and GuardTrellis's own files to report problems. Neither sends anything anywhere.

**GuardTrellis: Set Up GitHub Copilot Hooks** writes `~/.copilot/hooks/guardtrellis.json`, after showing you the change. **Set Up Shared GitHub Copilot Hooks for This Repository** writes `.github/hooks/guardtrellis.json` in the repository you choose, which names no user name or path on your computer.
