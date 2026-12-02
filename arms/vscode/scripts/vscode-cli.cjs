// How to run VS Code's command line (for `--install-extension <vsix>`) from the path of the
// VS Code executable that @vscode/test-electron downloaded or VSCODE_EXECUTABLE names.
//
// The Windows VSIX fix (guardtrellis-VScode, fix/windows-vsix-cli-path): do not run
// bin/code.cmd. Node refuses to spawn a .cmd or .bat file without a shell (CVE-2024-27980),
// and a shell would re-parse the VSIX path. Run the Electron executable itself as Node
// (ELECTRON_RUN_AS_NODE=1) on the app's out/cli.js instead, which works the same on every OS.
'use strict';

const path = require('node:path');

function appDirectory(executable, platform = process.platform) {
  const api = platform === 'win32' ? path.win32 : path.posix;
  const directory = api.dirname(executable);
  // macOS: Visual Studio Code.app/Contents/MacOS/Electron -> Contents/Resources/app.
  return platform === 'darwin'
    ? api.resolve(directory, '..', 'Resources', 'app')
    : api.resolve(directory, 'resources', 'app');
}

/** The command, arguments and environment that run VS Code's CLI with `args`, without a shell. */
function vscodeCli(executable, args, platform = process.platform, env = process.env) {
  const api = platform === 'win32' ? path.win32 : path.posix;
  if (!api.isAbsolute(executable)) {
    throw new Error('The VS Code executable path must be absolute.');
  }
  return {
    command: executable,
    args: [api.join(appDirectory(executable, platform), 'out', 'cli.js'), ...args],
    options: { env: { ...env, ELECTRON_RUN_AS_NODE: '1' }, shell: false, stdio: 'inherit', timeout: 120_000 },
  };
}

module.exports = { appDirectory, vscodeCli };
