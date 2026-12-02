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
(`tests/conformance/run.py`) through the extension's own protocol client.

### Protocol types

`src/protocol.generated.ts` is generated from the schema. After a schema change, run
`npm run generate`; `npm run build` fails while the file is out of date, and a unit test checks
the generated constants against the schema.

### Desktop tests

The desktop tests use `@vscode/test-electron` with isolated profiles. They download VS Code
from `update.code.visualstudio.com`, or use `VSCODE_EXECUTABLE` when downloads are unavailable.
Run them under `xvfb-run -a` on headless Linux.

```sh
npm run test:host          # this folder as the development extension; needs GUARDTRELLIS_TEST_BINARY
npm run test:restricted    # Restricted Mode leaves the extension inactive
npm run test:package -- /absolute/path/to/guardtrellis-vscode-linux-x64-0.2.1.vsix
```

`test:package` installs a VSIX into a clean profile through VS Code's own `out/cli.js`, run as
Node by the VS Code executable, which also works on Windows (`scripts/vscode-cli.cjs`).

## Build the platform VSIX

Each platform VSIX carries the one-folder `guardtrellis` binary at `bin/guardtrellis/`. Build
the binary with `packaging/binary/build.py`, compile the extension, check what would ship, and
package it with the repository's builder, which pins `vsce`:

```sh
npm ci --ignore-scripts && npm run build && npm run check:inventory
cd ../..
python3 packaging/vsix/build_platform_vsix.py --extension arms/vscode --out dist/vsix \
  --version "$(cat VERSION)" --no-dependencies --pre-release --binary linux-x64=dist/guardtrellis
```

`.github/workflows/vscode.yml` does this for Linux, macOS and Windows, installs each VSIX in
VS Code and runs the desktop tests against it.

## Release

Publishing waits for the owner's decisions: the Marketplace publisher ID replaces the single
placeholder in `package.json` (`publisher`), and the Marketplace and Open VSX tokens belong to
the publisher accounts. Upload the exact VSIX files CI built and tested, one per platform, and
record their SHA-256 digests. Use fictional examples in tests, listing screenshots, and support
material.
