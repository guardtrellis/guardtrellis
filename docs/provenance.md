# Provenance

Where each part of this repo came from.

## `sdk/`: the SDK, moved in place

The SDK has always lived in this repo. On the platform branch, commit "Move the SDK into
sdk/" moves every file of `main` at `e45c759c977677085f071484195a2c6f21e1bfd9` (v0.2.1 plus the
code-owners commit, #112) under `sdk/` as a pure rename: 236 files, no line changed. Its
history follows with `git log --follow`.

- The platform bootstrap after it changed `sdk/pyproject.toml` (hypothesis and
  import-linter in `dev`, pyinstaller in a new `binary` group) and regenerated `sdk/uv.lock`
  with uv 0.8.17, the version CI pins: packages were only added, and the lock's format
  revision and some markers were rewritten by that uv version. It also added stub modules,
  `sdk/tests/conftest.py`, `sdk/tests/quarantine.txt` and `sdk/tests/test_platform_structure.py`.
  import-linter has no contract yet; WS1.4a adds it.
- The move put `main`'s `.github/` under `sdk/.github/`, where GitHub never reads it. PR #148
  (round 3) emptied it: `release.yml` is back in the root `.github/workflows/` under the same
  name and environments, building `sdk/`; the root `sdk.yml` and `codeql.yml` replace `ci.yml`
  and `codeql.yml`; the issue templates are in `.github/ISSUE_TEMPLATE/`; the pull request
  template is merged into the root one; and the root `CODEOWNERS` and `dependabot.yml` cover
  the SDK's. `scripts/check_workflows.py` fails on any workflow below the top level.
- The platform work before 2 Dec 2026 was done in a private repo with the SDK as a squashed
  import of the same commit. Every later commit was replayed here with an identical tree, so
  the reviewed states carry over exactly.

Arms come from other repos. Those are imported squashed, each as one commit from a pinned
source commit, so no private history becomes public; nothing is pushed back to a source repo.

## `arms/vscode/`: guardtrellis-VScode, imported squashed

- **Source:** guardtrellis/guardtrellis-vscode (private), branch `codex/guardtrellis-vscode-preview`,
  commit `b9e0d2c2a44ac50023abf852241b8651b378f27a` ("Fix Windows EOL assertion in active-file host
  test"). **Licence:** Apache-2.0 (`arms/vscode/LICENSE.txt`).
- **Import:** commit "Import guardtrellis-VScode at b9e0d2c (squashed)" copies that commit's tree
  unchanged; only `.git` was left out. Its history stays in the source repo.
- **Windows VSIX fix** (`fix/windows-vsix-cli-path`). On 24 December 2026 the maintainer
  confirmed that the branch covered exactly two changes. Both appear in the imported
  `b9e0d2c` tree, although its changelog omits them. The branch ref was unavailable for
  a direct commit comparison.
  - `scripts/test-host.cjs` ran VS Code's executable as Node on `resources/app/out/cli.js`
    to install the VSIX without a shell. This behaviour remains in `scripts/vscode-cli.cjs`.
  - `scripts/package.cjs` normalised Windows separators to `/` when comparing vsce's file
    list. This check remains in `scripts/check-inventory.cjs`.

  `test/unit/windows-vsix.test.cjs` covers both behaviours.
- **Left out by the commits after the import** (WS2.5): the Python bridge `runtime/policy.py` and
  `requirements/runtime.txt`, replaced by `guardtrellis check --protocol 1`; `src/policy.ts` and
  `src/runtime.ts`, replaced by the protocol client; `test/policy_test.py` and
  `test/policy.test.cjs`, replaced by `test/unit/`; `scripts/package.cjs`, replaced by
  `packaging/vsix/build_platform_vsix.py`; and `.github/workflows/checks.yml`, replaced by the
  root `.github/workflows/vscode.yml` (GitHub runs only root workflows).

## `examples/demo/`: guardtrellis-demo, imported squashed

- **Source:** guardtrellis/guardtrellis-demo (private), `main` at
  `9492c882dc1b7ec39d3a7084240309e9574a1f12`. **Licence:** Apache-2.0, the same as this repo;
  no NOTICE.
- **Import:** commit "Import guardtrellis-demo at 9492c88 (squashed)" copies that commit's tree
  unchanged; only `.git` was left out. Its history stays in the source repo; the clone used
  was shallow.
- **Changes after the import** (WS2.6) are listed in `examples/demo/README.md` under "Origin":
  a flat layout, the workspace SDK as an editable path dependency instead of the PyPI 0.1.4
  pin, the SDK's own Gemini adapter, sample inputs in a fixtures file, offline tests, and the
  private repo's organisation-migration runbook left out.

## `arms/cursor/`: guardtrellis-cursor, the parts that fit a thin arm

- **Source:** guardtrellis-cursor (public, by Sahil Mathur), commit
  `bed25dbaaf2296ed2ca71884d1c50257168e333c` ("Document published Cursor preview downloads").
  **Licence:** Apache-2.0; its `LICENSE` and `NOTICE` are kept.
- **Kept, byte-identical** (commit "Import guardtrellis-cursor's marketplace assets, LICENSE
  and NOTICE at bed25db"): `assets/publisher-logo.svg` as `arms/cursor/assets/publisher-logo.svg`;
  `plugins/guardtrellis-cursor/assets/logo.svg` and `LICENSE` under `arms/cursor/plugin/`. The
  plugin's `NOTICE` keeps the original text unchanged, followed by an addendum (Apache-2.0
  §4(d)) that says how this plugin differs and lists the files modified from the source (§4(b)).
- **Adapted** (WS2.4): `.cursor-plugin/marketplace.json` and the plugin's
  `.cursor-plugin/plugin.json` (same names; version from `VERSION`; description and paths for
  the new layout); the `guardtrellis-setup`, `guardtrellis-health` and `guardtrellis-remove`
  commands, rewritten for the binary and `guardtrellis doctor`; `hooks/hooks.json`, now
  install's own entries for every Cursor event (generated, `failClosed: true`) instead of one
  advisory prompt hook.
- **Left out:** the prompt runtime and its own secret signatures and email/phone masking
  (`adapters/`, `runtime/`, `scripts/guardtrellis.sh`, `scripts/runtime_setup.py`), the
  `guardtrellis-prepare` command and its prefill flow, the workspace helper and release
  tooling (`scripts/cursor_*.py`, `integrations/`), the Codex adapter (`plugins/guardtrellis/`),
  their tests and CI (`tests/`, `.github/workflows/cursor-native.yml`): the SDK decides now,
  and an arm holds no detection or masking logic and no Python. `README.md`, `SUPPORT.md`,
  `PRIVACY.md`, `TERMS.md`, `COMPATIBILITY.md`, `SECURITY.md`, `MAINTAINING.md`,
  `REVIEWER.md` and `PUBLIC-EVIDENCE.md` describe that preview runtime, its data flows and
  its evidence, so they are replaced by `arms/cursor/README.md`; the support, privacy and
  incident terms the marketplace listing needs wait for the support address.

`arms/claude-code/` and `arms/codex/` were written new in WS2.1-2.2; nothing was imported from
guardtrellis-agent-plugins.

## Pending imports

| Path | Source | Blocked on | Wave |
| --- | --- | --- | --- |
| None: `arms/claude-code/`, `arms/codex/` and `arms/copilot/` were written fresh in WS2; nothing from guardtrellis-agent-plugins (private, "All rights reserved") was imported | | | |
