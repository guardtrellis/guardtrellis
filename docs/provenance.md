# Provenance

Every import into this repo is recorded here. Imports are squashed (decided 28 Nov 2026):
each lands as one commit taken from a pinned source commit, so no private history becomes
public. The full history stays in the source repo. Nothing is ever pushed back to a source repo.

| Path | Source repo | Source commit | Licence | Wave | Imported in |
| --- | --- | --- | --- | --- | --- |
| `sdk/` | [guardtrellis/guardtrellis](https://github.com/guardtrellis/guardtrellis) (public) | `e45c759c977677085f071484195a2c6f21e1bfd9` (v0.2.1 plus the code-owners commit, #112) | Apache-2.0 | 1 | WS1.0b bootstrap |

## Notes on `sdk/`

- The import commit holds `sdk/` as the exact tree of the source commit (its tree hash equals
  `e45c759^{tree}` upstream). The bootstrap commit after it then changed `sdk/pyproject.toml`
  (hypothesis and import-linter in `dev`, pyinstaller in a new `binary` group) and
  regenerated `sdk/uv.lock` with uv 0.8.17, the version CI pins: packages were only added,
  and the lock's format revision and some markers were rewritten by that uv version. It also
  added stub modules, `sdk/tests/conftest.py`, `sdk/tests/quarantine.txt` and
  `sdk/tests/test_platform_structure.py`. import-linter has no contract yet; WS1.4a adds it.
- `sdk/.github/` came along unchanged. GitHub only runs workflows and reads code owners from
  the repo root, so it is inert here; the SDK's tests still read `sdk/.github/workflows/release.yml`,
  and the Wave 4 release pipeline uses it as the reference.
- The repo's live CI is `.github/workflows/sdk.yml` at the root. CodeQL is not enabled while
  the repo is private, because code scanning on private repos needs GitHub Advanced Security;
  it returns in Wave 4 when the repo goes public.

## Pending imports

| Path | Source | Blocked on | Wave |
| --- | --- | --- | --- |
| `arms/vscode/` | guardtrellis-VScode (private, Apache-2.0) | Pin commit, including `fix/windows-vsix-cli-path` | 2 |
| `arms/cursor/` | guardtrellis-cursor (public, Apache-2.0) | Pin commit | 2 |
| `arms/claude-code/`, `arms/codex/` | guardtrellis-agent-plugins (private, "All rights reserved") | Sahil's relicensing comment | 2 |
| `examples/demo/` | guardtrellis-demo (private, Apache-2.0) | Pin commit | 2 |
