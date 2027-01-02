// The Windows VSIX fix carried over from guardtrellis-VScode (fix/windows-vsix-cli-path):
// install a VSIX by running VS Code's own executable as Node on out/cli.js, never bin/code.cmd
// (Node will not spawn a .cmd without a shell), and compare vsce's file list with "/" names.
'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { appDirectory, vscodeCli } = require('../../scripts/vscode-cli.cjs');
const { compare, expectedFiles, normalize } = require('../../scripts/check-inventory.cjs');

test('on Windows the CLI is Code.exe running resources\\app\\out\\cli.js as Node, without a shell', () => {
  const exe = 'C:\\Users\\Fictional\\.vscode-test\\vscode-win32-x64-archive-1.148.0\\Code.exe';
  const cli = vscodeCli(exe, ['--install-extension', 'C:\\dist\\guardtrellis-vscode-win32-x64-0.2.1.vsix'], 'win32', { PATH: 'x' });
  assert.equal(cli.command, exe);
  assert.equal(cli.args[0], 'C:\\Users\\Fictional\\.vscode-test\\vscode-win32-x64-archive-1.148.0\\resources\\app\\out\\cli.js');
  assert.deepEqual(cli.args.slice(1), ['--install-extension', 'C:\\dist\\guardtrellis-vscode-win32-x64-0.2.1.vsix']);
  assert.equal(cli.options.shell, false);
  assert.equal(cli.options.env.ELECTRON_RUN_AS_NODE, '1');
  assert.equal(cli.options.env.PATH, 'x');
  assert.equal([cli.command, ...cli.args].some(part => /code\.cmd$/i.test(part)), false);
});

test('on macOS and Linux the app folder is found the same way', () => {
  assert.equal(
    appDirectory('/tmp/.vscode-test/Visual Studio Code.app/Contents/MacOS/Electron', 'darwin'),
    '/tmp/.vscode-test/Visual Studio Code.app/Contents/Resources/app',
  );
  assert.equal(vscodeCli('/opt/vscode/code', [], 'linux').args[0], '/opt/vscode/resources/app/out/cli.js');
  assert.throws(() => vscodeCli('code', [], 'linux'), /absolute/);
  assert.throws(() => vscodeCli('Code.exe', [], 'win32'), /absolute/);
});

test('a build that keeps resources/app in a commit folder next to the executable is found', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-layout-'));
  try {
    const nested = path.join(root, '0a1b2c3d4e', 'resources', 'app');
    fs.mkdirSync(path.join(nested, 'out'), { recursive: true });
    fs.writeFileSync(path.join(nested, 'out', 'cli.js'), '');
    const platform = process.platform === 'win32' ? 'win32' : 'linux';
    assert.equal(appDirectory(path.join(root, 'Code.exe'), platform), nested);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('vsce file lists with Windows separators compare equal to "/" ones', () => {
  const expected = ['package.json', 'out/extension.js', 'assets/icon.png'];
  assert.deepEqual(normalize(['out\\extension.js', 'assets\\icon.png']), ['out/extension.js', 'assets/icon.png']);
  assert.deepEqual(compare(['package.json', 'out\\extension.js', 'assets\\icon.png'], expected, false), []);
  assert.deepEqual(compare(['package.json', 'out\\extension.js', 'assets\\icon.png', 'bin\\guardtrellis\\guardtrellis.exe'], expected, true), []);
});

test('the inventory check refuses extra, missing or misplaced files', () => {
  const expected = ['package.json', 'out/extension.js'];
  assert.deepEqual(compare(['package.json', 'out/extension.js', 'src\\extension.ts'], expected, false), ['unexpected src/extension.ts']);
  assert.deepEqual(compare(['package.json'], expected, false), ['missing out/extension.js']);
  assert.deepEqual(compare(['package.json', 'out/extension.js', 'bin/guardtrellis/guardtrellis'], expected, false),
    ['unexpected bin/guardtrellis/guardtrellis']);
  assert.deepEqual(compare(['package.json', 'out/extension.js'], expected, true), ['missing bin/guardtrellis/']);
  const shipped = expectedFiles();
  assert.ok(shipped.includes('out/extension.js') && shipped.includes('out/protocol.generated.js'));
  assert.equal(shipped.some(file => file.startsWith('src/') || file.startsWith('test/')), false);
});
