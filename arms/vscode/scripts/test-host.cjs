const { spawnSync } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { runTests } = require('@vscode/test-electron');
const manifest = require('../package.json');
const { vscodeCli } = require('./vscode-cli.cjs');

const root = path.resolve(__dirname, '..');
const hostTests = path.join(root, 'test', 'host.cjs');

function run(executable, args, env, timeout = 120_000) {
  const result = spawnSync(executable, args, { env, stdio: 'inherit', timeout });
  if (result.error || result.status !== 0) {
    throw result.error || new Error(`VS Code exited with ${result.status ?? result.signal}`);
  }
}

async function resolveExecutable(profile) {
  if (process.env.VSCODE_EXECUTABLE) return process.env.VSCODE_EXECUTABLE;
  const handoff = path.join(profile, 'vscode-path');
  run(process.execPath, [path.join(__dirname, 'download-vscode.cjs'), handoff], process.env, 600_000);
  return fs.readFile(handoff, 'utf8');
}

async function main(args) {
  const restricted = args.at(-1) === '--restricted';
  const source = restricted ? args.slice(0, -1) : args;
  const vsix = source.length === 2 && source[0] === '--vsix' ? path.resolve(source[1]) : undefined;
  if (source.length && !vsix) {
    throw new Error('Usage: test:host, test:restricted, or test:package -- <path.vsix> [--restricted]');
  }
  // A VSIX built for this platform carries its own binary; other runs need one named here.
  if (!restricted && !vsix && !path.isAbsolute(process.env.GUARDTRELLIS_TEST_BINARY || '')) {
    throw new Error('Set GUARDTRELLIS_TEST_BINARY to the absolute path of a guardtrellis binary.');
  }
  if (vsix) {
    await fs.access(vsix);
  }
  const legacy = restricted ? '' : process.env.GUARDTRELLIS_TEST_LEGACY_BINARY || '';
  if (legacy) {
    if (!path.isAbsolute(legacy)) {
      throw new Error('GUARDTRELLIS_TEST_LEGACY_BINARY must be an absolute path.');
    }
    await fs.access(legacy);
  }

  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'gt-vscode-'));
  const userData = path.join(profile, 'user-data');
  const extensions = path.join(profile, 'extensions');
  const workspace = path.join(profile, 'workspace');
  const profileArgs = [`--user-data-dir=${userData}`, `--extensions-dir=${extensions}`];
  const launchArgs = [
    ...profileArgs, '--disable-gpu', '--skip-welcome', '--skip-release-notes', '--new-window', workspace,
  ];
  const extensionId = process.env.GUARDTRELLIS_TEST_EXTENSION_ID || `${manifest.publisher}.${manifest.name}`;
  const testEnv = {
    GUARDTRELLIS_TEST_EXTENSION_ID: extensionId,
    GUARDTRELLIS_TEST_RESTRICTED: restricted ? '1' : '0',
    GUARDTRELLIS_TEST_BINARY: vsix ? '' : process.env.GUARDTRELLIS_TEST_BINARY || '',
    GUARDTRELLIS_TEST_LEGACY_BINARY: legacy,
  };

  try {
    const executable = await resolveExecutable(profile);
    await fs.mkdir(workspace);
    await fs.writeFile(path.join(workspace, 'fixture.txt'), 'Fictional test workspace.\n');
    await fs.mkdir(path.join(userData, 'User'), { recursive: true });
    await fs.writeFile(path.join(userData, 'User', 'settings.json'), JSON.stringify({
      'telemetry.telemetryLevel': 'off',
      'security.workspace.trust.startupPrompt': 'never',
      'security.workspace.trust.banner': 'never',
      'security.workspace.trust.emptyWindow': false,
      'window.restoreWindows': 'none',
    }));

    // A separate, inert development extension makes the test runner available
    // when exercising the installed VSIX or an untrusted workspace.
    const harness = path.join(profile, 'harness');
    await fs.mkdir(harness);
    await fs.writeFile(path.join(harness, 'package.json'), JSON.stringify({
      publisher: 'guardtrellis-tests',
      name: 'host-harness',
      version: '0.0.1',
      engines: manifest.engines,
      capabilities: { untrustedWorkspaces: { supported: true } },
    }));

    if (vsix) {
      const cli = vscodeCli(path.resolve(executable), [...profileArgs, '--install-extension', vsix]);
      run(cli.command, cli.args, cli.options.env);
      // Restricted Mode can hide a disabled extension from the test API. Confirm
      // installation separately so a missing package cannot look like a pass.
      const installed = JSON.parse(await fs.readFile(path.join(extensions, 'extensions.json'), 'utf8'));
      if (!installed.some(item => item.identifier?.id?.toLowerCase() === extensionId.toLowerCase())) {
        throw new Error('The test profile does not contain the expected VSIX.');
      }
    }

    if (restricted) {
      run(executable, [
        ...launchArgs, '--no-sandbox', '--disable-updates', '--no-cached-data',
        `--extensionDevelopmentPath=${harness}`,
        ...(vsix ? [] : [`--extensionDevelopmentPath=${root}`]),
        `--extensionTestsPath=${hostTests}`,
      ], { ...process.env, ...testEnv });
    } else {
      await runTests({
        vscodeExecutablePath: executable,
        extensionDevelopmentPath: vsix ? harness : root,
        extensionTestsPath: hostTests,
        extensionTestsEnv: testEnv,
        launchArgs,
      });
    }
  } finally {
    await fs.rm(profile, { recursive: true, force: true, maxRetries: 3, retryDelay: 200 });
  }
}

main(process.argv.slice(2)).catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
