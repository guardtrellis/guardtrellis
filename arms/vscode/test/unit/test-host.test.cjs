// Run the real test entry point against a local, inert stand-in for test-electron.
// A failed extraction can leave a reader waiting for EOF even after a successful retry.
'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

function trial(t, mode) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-test-host-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const arm = path.resolve(__dirname, '../..');
  fs.copyFileSync(path.join(arm, 'package.json'), path.join(dir, 'package.json'));
  const scripts = path.join(dir, 'scripts');
  fs.mkdirSync(scripts);
  for (const name of ['test-host.cjs', 'vscode-cli.cjs', 'download-vscode.cjs']) {
    const source = path.join(arm, 'scripts', name);
    fs.copyFileSync(source, path.join(scripts, name));
  }
  const fake = path.join(dir, 'node_modules/@vscode/test-electron');
  fs.mkdirSync(fake, { recursive: true });
  fs.writeFileSync(path.join(fake, 'index.js'), `
    const fs = require('node:fs');
    const { spawn } = require('node:child_process');
    exports.downloadAndUnzipVSCode = async ({ version }) => {
      fs.appendFileSync('events', 'download ' + version + '\\n');
      spawn(process.execPath, ['-e', 'process.stdin.resume()'], {
        stdio: ['pipe', 'ignore', 'ignore'],
      });
      if (process.env.TRIAL === 'download-error') throw new Error('download failed');
      return process.execPath;
    };
    exports.runTests = async options => {
      if (options.vscodeExecutablePath !== process.execPath) throw new Error('wrong executable');
      fs.appendFileSync('events', 'host\\n');
      if (process.env.TRIAL === 'host-error') throw new Error('host failed');
    };
  `);
  const result = spawnSync(process.execPath, [path.join(scripts, 'test-host.cjs')], {
    cwd: dir, encoding: 'utf8', timeout: 10_000,
    env: {
      ...process.env, TRIAL: mode, TMPDIR: dir, TMP: dir, TEMP: dir,
      VSCODE_EXECUTABLE: mode === 'local' ? process.execPath : '',
      VSCODE_VERSION: '1.148.0', GUARDTRELLIS_TEST_BINARY: process.execPath,
      GUARDTRELLIS_TEST_LEGACY_BINARY: '',
    },
  });
  const events = fs.readFileSync(path.join(dir, 'events'), 'utf8').trim().split('\n');
  assert.ifError(result.error);
  assert.ok(!fs.readdirSync(dir).some(name => name.startsWith('gt-vscode-')));
  return { result, events };
}

test('a leftover extractor cannot keep a completed host test alive', t => {
  const { result, events } = trial(t, 'retry');
  assert.deepEqual(events, ['download 1.148.0', 'host']);
  assert.equal(result.status, 0, result.stderr);
});

test('a download failure exits without running the host', t => {
  const { result, events } = trial(t, 'download-error');
  assert.deepEqual(events, ['download 1.148.0']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /download failed/);
});

test('a host failure after a download retry remains a failure', t => {
  const { result, events } = trial(t, 'host-error');
  assert.deepEqual(events, ['download 1.148.0', 'host']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /host failed/);
});

test('an existing local executable bypasses the download', t => {
  const { result, events } = trial(t, 'local');
  assert.deepEqual(events, ['host']);
  assert.equal(result.status, 0, result.stderr);
});
