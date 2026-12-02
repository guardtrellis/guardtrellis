# Changelog

## 0.2.1

Moved into the GuardTrellis repository (`arms/vscode/`); the version now follows the repository's `VERSION`.

- Checks run in the `guardtrellis` binary over editor protocol 1 (`guardtrellis check --protocol 1`). The Python runtime bridge, its requirements file and the `guardtrellis.pythonPath` setting are gone.
- Platform-specific builds carry the binary inside the extension. Without one, set `guardtrellis.binaryPath` in User Settings to an absolute path; the extension never searches `PATH` or the workspace for it.
- Automatic checks: open files are checked after changes and saves, and findings appear in the Problems panel by finding code. Secrets only by default; personal details with `guardtrellis.autoCheck.policy`. Files over `guardtrellis.autoCheck.maxFileSize` (1 MB by default) are skipped.
- **GuardTrellis: Set Up GitHub Copilot Hooks** previews `guardtrellis install copilot --scope project` and applies it after you confirm.
- Finding codes the extension does not know are shown as they are, instead of failing the check.

## 0.1.0

Initial desktop pre-release.

- Prepare a draft from a single editor selection using the local GuardTrellis SDK privacy policy.
- Check a selection or the active local file at the input, output, retrieval, or tool stage. Choose Privacy, Secrets, Audit, JSON Validation, or Tool Validation and inspect the latest findings.
- Validate strict JSON against an optional schema and validate JSON arguments for a named tool. Enable formatted phone detection, supported connection-URI and Stripe checks, or per-check blocked literals as needed.
- Review, copy, or discard an accepted draft in a read-only preview. Recognized secrets and failed checks withhold the draft.
- Verify the configured Python 3.12 runtime with **GuardTrellis: Check Setup**.
