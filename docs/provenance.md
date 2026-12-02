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
- `sdk/.github/` holds the SDK's former root workflows unchanged. GitHub only runs workflows
  from the repo root, so they are inert there; the SDK's tests still read
  `sdk/.github/workflows/release.yml`. Bringing `codeql.yml` back to the root is on the runbook's
  "Before the first push" list, and `release.yml` on "Before `feat/platform` merges into
  `main`".
- The platform work before 2 Dec 2026 was done in a private repo with the SDK as a squashed
  import of the same commit. Every later commit was replayed here with an identical tree, so
  the reviewed states carry over exactly.

Arms come from other repos. Those are imported squashed, each as one commit from a pinned
source commit, so no private history becomes public; nothing is pushed back to a source repo.

## Pending imports

| Path | Source | Blocked on | Wave |
| --- | --- | --- | --- |
| `arms/vscode/` | guardtrellis-VScode (private, Apache-2.0) | Pin commit, including `fix/windows-vsix-cli-path` | 2 |
| `arms/cursor/` | guardtrellis-cursor (public, Apache-2.0) | Pin commit | 2 |
| `arms/claude-code/`, `arms/codex/` | guardtrellis-agent-plugins (private, "All rights reserved") | Sahil's relicensing comment | 2 |
| `examples/demo/` | guardtrellis-demo (private, Apache-2.0) | Pin commit | 2 |
