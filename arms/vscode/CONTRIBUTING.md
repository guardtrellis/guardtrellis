# Develop and release GuardTrellis for VS Code

The extension lives in `arms/vscode/` of the GuardTrellis repository. It is a thin client: every
detection and policy decision is made by the `guardtrellis` binary (the SDK in `sdk/`), reached
through editor protocol 1 (`docs/spec/protocol-v1.schema.json`). No detection logic, finding
codes or Python belong here; `scripts/check_duplication.py` at the repository root checks this.

## Local development

Use Node.js 22. From `arms/vscode/`:

```sh
npm ci --ignore-scripts
npm run lint
npm test
```

`npm test` compiles `src/` to `out/` and runs the unit tests in `test/unit/` with Node's test
runner and a mocked `vscode` module. Tests that need a real binary run when
`GUARDTRELLIS_TEST_BINARY` names one, for example the SDK's development environment:

```sh
(cd ../../sdk && uv sync --frozen --all-extras --group dev)
export GUARDTRELLIS_TEST_BINARY="$PWD/../../sdk/.venv/bin/guardtrellis"
npm test
GT_CONFORMANCE_PYTHON="$PWD/../../sdk/.venv/bin/python" npm run test:conformance
```

`npm run test:conformance` runs the protocol cases of the conformance suite
(`tests/conformance/run.py`) through the extension's own protocol client. The hooks tests that
pass `--policy` run when the binary's `install` takes it, and the stable-path test needs a
standalone (frozen) binary, as CI builds it.

### Protocol types

`src/protocol.generated.ts` is generated from the schema. After a schema change, run
`npm run generate`; `npm run build` fails while the file is out of date, and a unit test checks
the generated constants against the schema.

### Desktop tests

The desktop tests use `@vscode/test-electron` with isolated profiles. They download VS Code
from `update.code.visualstudio.com`, or use `VSCODE_EXECUTABLE` when downloads are unavailable.
Run them under `xvfb-run -a` on headless Linux.

Use a disposable desktop session. The trusted-workspace tests temporarily
use the clipboard and restore its previous **text** at the end. Do not copy
anything while the tests run. They exercise all five editor profiles, including
malformed JSON and a tool name that differs from the allowed name. The same
suite checks draft limits at 99,999, 100,000 and 100,001 characters, including
400,000 UTF-8 bytes, and diagnostic offsets after an emoji.

```sh
npm run test:host          # this folder as the development extension; needs GUARDTRELLIS_TEST_BINARY
npm run test:restricted    # Restricted Mode leaves the extension inactive
npm run test:package -- /absolute/path/to/guardtrellis-vscode-linux-x64-<version>.vsix
npm run test:package -- /absolute/path/to/guardtrellis-vscode-linux-x64-<version>.vsix --restricted
```

The last command checks the installed package in Restricted Mode. It verifies
installation in the temporary profile before checking that the extension
stays inactive and the draft command is unavailable in the untrusted folder.

To rehearse an editor upgrade while the Python package is still on 0.2.1, also set
`GUARDTRELLIS_TEST_LEGACY_BINARY` to the absolute executable path from a separate,
trusted 0.2.1 environment. Run both `test:host` and `test:package` above. Keep
`GUARDTRELLIS_TEST_BINARY` on the matching platform version for `test:host`.
The development extension should report the protocol mismatch, withhold the draft
and recover when the matching binary returns. The installed VSIX should continue
using its own binary. The tests restore the temporary profile's original setting.

`test:package` installs a VSIX into a clean profile through VS Code's own `out/cli.js`, run as
Node by the VS Code executable, which also works on Windows (`scripts/vscode-cli.cjs`).

## Build the platform VSIX

Each platform VSIX carries the one-folder `guardtrellis` binary at `bin/guardtrellis/` (with its
build manifest, `guardtrellis-manifest.json`), the manifest's SHA-256 (`guardtrellis-binary.json`,
which the extension checks, with every file of the build, before using the binary) and
`ThirdPartyNotices.txt`. `.github/workflows/vscode.yml` builds one for every
target; by hand, on the target's OS:

```sh
# 1. The binary (packaging/binary/build.py, which writes the manifest and prints its SHA-256)
#    and its SBOM (packaging/sbom/gt_sbom.py binary ... --build dist/guardtrellis).
# 2. Third-party notices from the archive's SBOM and the build environment's licence files:
archive="../../dist/guardtrellis-$(cat ../../VERSION)-linux-x64.tar.gz"
node scripts/third-party-notices.cjs --sbom "$archive.cdx.json" \
  --site-packages <build env site-packages> --python-license <CPython LICENSE.txt> \
  --native-licenses ../../packaging/sbom/licenses --out notices.txt
# 3. Stage exactly what ships, without development fields:
npm ci --ignore-scripts && npm run build
npm run stage -- --out /tmp/extension --manifest-sha256 <sha256 of dist/guardtrellis/guardtrellis-manifest.json> \
  --binary-version "$(cat ../../VERSION)" --notices notices.txt
npm run check:inventory -- --staged /tmp/extension
# 4. Package with the repository's builder, which pins vsce, and check the result:
python3 ../../packaging/vsix/build_platform_vsix.py --extension /tmp/extension --out dist/vsix \
  --version "$(cat ../../VERSION)" --no-dependencies --pre-release --sbom --binary "linux-x64=$archive"
npm run check:inventory -- --vsix "dist/vsix/guardtrellis-vscode-linux-x64-$(cat ../../VERSION).vsix" \
  --binary-sbom "$archive.cdx.json"
```

The extension ships no runtime npm modules. Keep the development lockfile for `npm ci` in
the source checkout. Staging it would make npm report build tools as shipped components.
The VSIX inventory should list only the CLI, with the archive's components nested under it.
With `--sbom`, use the archive and adjacent `.cdx.json` from the same build. The builder
checks the archive name, target, version and SHA-256 before packaging. Stage each target
separately so its manifest pin and third-party notices also match.

CI's VSIX files are for testing only. Release VSIXs come from the attested release archives
(`build_platform_vsix.py --release-dir`).

## Release

Keep the extension ID `guardtrellis.guardtrellis-vscode` stable. Confirm the publisher
and access in each store before submitting anything. The listing links to
GitHub Issues for support. Use the private reporting route in `SUPPORT.md` for security
concerns. Follow the release checklist in `README.md` for store access, signing and
notices. Upload the exact VSIX files CI built from release archives and tested, one per
platform, and record their SHA-256 digests. Use fictional examples in tests, listing
screenshots and support material.
