# Changelog

## 0.3.0

Moved into the GuardTrellis repository (`arms/vscode/`); the version now follows the repository's `VERSION`.

- Checks run in the `guardtrellis` binary over editor protocol 1 (`guardtrellis check --protocol 1`). The Python runtime bridge, its requirements file and the `guardtrellis.pythonPath` setting are gone.
- Platform-specific builds carry the binary inside the extension and check it against the build it was made from. With your permission, the extension places a verified copy at the stable path the install scripts use (`guardtrellis self-install`), and hooks name only that path, so they keep working across updates and after uninstalling. Without a bundled binary (a development build), set `guardtrellis.binaryPath` in User Settings; the extension never searches `PATH` or the workspace for it.
- Automatic checks: open files are checked after changes and saves, whole, and findings appear in the Problems panel by finding code. Secrets only by default; personal details with `guardtrellis.autoCheck.policy`. A file that was not checked (over `guardtrellis.autoCheck.maxFileSize` or while the binary is missing) says so, and the status bar shows when GuardTrellis is not checking.
- GitHub Copilot hooks: **Set Up GitHub Copilot Hooks** (your own configuration), **Set Up Shared GitHub Copilot Hooks for This Repository** (a portable file, on explicit request) and **Remove Hooks**, each previewed as a diff and applied after you confirm, with the policy in `guardtrellis.hooks.policy` passed explicitly.
- **Show Setup Report** shows `guardtrellis doctor`'s checks; problems are surfaced at start-up.
- `ThirdPartyNotices.txt` lists the bundled components with licence texts or references, including links to the Microsoft runtime terms on Windows.
- Finding codes the extension does not know are shown as they are, instead of failing the check.
- Checks are decided as hooks decide them, by the same engine and policies: a draft (Input) like tool output, so it comes back masked (secrets under Secrets and Privacy, personal details under Privacy), and other text and automatic checks as a file's content, where findings are blocked; Audit reports everything as warnings. Your GuardTrellis configuration applies, and in a trusted workspace the repository's `.guardtrellis.toml` too; inline suppression markers never hide a finding from automatic checks. Text is checked whole up to the protocol's limits (100,000 characters and 400,000 UTF-8 bytes); past them, or when a check could not finish, no draft is prepared and the reason is shown.
- The **Connection strings** and **Stripe-shaped keys** options are gone: both are always checked, as for hooks.
- The bundled binary is checked file by file against the build manifest it was built with (`guardtrellis-binary.json` now records the manifest's SHA-256), not only its executable.
- The extension asks once before it places its binary at the stable path, and never replaces a GuardTrellis you installed another way.

## 0.1.0

Initial desktop pre-release.

- Prepare a draft from a single editor selection using the local GuardTrellis SDK privacy policy.
- Check a selection or the active local file at the input, output, retrieval, or tool stage. Choose Privacy, Secrets, Audit, JSON Validation, or Tool Validation and inspect the latest findings.
- Validate strict JSON against an optional schema and validate JSON arguments for a named tool. Enable formatted phone detection, supported connection-URI and Stripe checks, or per-check blocked literals as needed.
- Review, copy, or discard an accepted draft in a read-only preview. Recognized secrets and failed checks withhold the draft.
- Verify the configured Python 3.12 runtime with **GuardTrellis: Check Setup**.
