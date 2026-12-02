# Develop and release GuardTrellis for VS Code

## Local development

Use Node.js 22 or later and CPython 3.12. From the repository root, create the dedicated Python virtual environment from [the setup guide](README.md#set-up-python) and install `requirements/runtime.txt` with that interpreter. Set `GUARDTRELLIS_TEST_PYTHON` to the interpreter's absolute path before running VS Code tests.

```sh
export GUARDTRELLIS_TEST_PYTHON="$HOME/.guardtrellis/runtime/bin/python"
```

```powershell
$env:GUARDTRELLIS_TEST_PYTHON = "$env:LOCALAPPDATA\GuardTrellis\runtime\Scripts\python.exe"
```

Run the build and tests from the repository root.

```sh
npm ci --ignore-scripts
npm run lint
npm run build
npm test
npm run test:host
npm run test:restricted
```

The desktop tests use `@vscode/test-electron` with isolated profiles. Set `VSCODE_VERSION` to a specific build or set `VSCODE_EXECUTABLE` to the absolute path to an existing VS Code desktop executable when downloads are unavailable. Run the host tests under `xvfb-run -a` on headless Linux. Exercise the minimum VS Code version in `engines.vscode` and the current Stable build on the platforms you intend to support. To debug interactively, open the folder in desktop VS Code and launch the Extension Development Host from Run and Debug.

Use fictional examples in tests, listing screenshots, and support material.

## Build and review the VSIX

For a review build, run `npm run package:review`. For the release candidate under the `SahilMathur` Marketplace publisher, run these commands after the source and release metadata are approved.

```sh
npm run package:release -- --publisher SahilMathur
npm run test:package -- dist/guardtrellis-vscode-0.1.0.vsix
```

The release command produces a pre-release VSIX. Open the archive and confirm the publisher and version in the manifest. Check that it includes the extension entry point, runtime requirements, listing and support docs, license, and original PNG icon. Check the file list for unexpected development files and private data. Record the SHA-256, source revision, tested builds and platforms, and results for the exact package. Use `sha256sum` on Linux, `shasum -a 256` on macOS, or `Get-FileHash -Algorithm SHA256` on Windows.

Install the candidate in a clean VS Code profile through **Extensions: Install from VSIX...** or `code --install-extension dist/guardtrellis-vscode-0.1.0.vsix`. Run **GuardTrellis: Check Setup**, then use the README's fictional email and phone selection. Confirm you can review, copy, and discard a draft. Check a selection and an active file using the policy commands, inspect the latest findings, and exercise the README's JSON Validation and Tool Validation examples. Confirm a failing check withholds the draft and that Restricted Mode behaves as documented. Keep the public compatibility claims within the tested platforms and builds.

## Marketplace upload

1. Review the release candidate, license, and the exact Marketplace listing copy. The docs list the existing public GuardTrellis support email. `assets/screenshot.png` shows a fictional example captured in desktop VS Code. Use a publicly reachable HTTPS URL if you add the screenshot to the Marketplace README.
2. Sign in to the publisher dashboard, select **SahilMathur**, and upload the same VSIX you installed and tested. [Marketplace publisher dashboard](https://marketplace.visualstudio.com/manage)
3. Wait for Microsoft to process the submission. Once the pre-release is available, install it from the listing and reproduce the setup and fictional draft flow. [VS Code publishing guide](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
