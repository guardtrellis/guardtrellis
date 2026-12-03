// Activation-time setup through the binary: self-install with the bundled digest, and doctor
// (the only command that gets PATH).
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { CLEAN_DOCTOR, fakeSpawn } = require('./helpers/load.cjs');
const { GuardTrellisClient } = require('../../out/client.js');
const setup = require('../../out/setup.js');

function client(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-setup-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const file = path.join(root, 'guardtrellis');
  fs.writeFileSync(file, 'fictional\n', { mode: 0o755 });
  return new GuardTrellisClient(async () => ({ path: file, source: 'configured' }));
}

function answering(t, answers) {
  return fakeSpawn(t, (_command, args, child) => {
    if (args[0] === 'version') {
      child.finish(0, { version: '0.2.1', protocols: [1] });
      return;
    }
    const [exit, stdout, stderr] = answers[args[0]];
    child.finish(exit, stdout, stderr);
  });
}

const signal = () => new AbortController().signal;

test('self-install gets the manifest digest and reports the stable path', async t => {
  const stable = '/home/u/.local/share/guardtrellis/bin/guardtrellis';
  const { spawn } = answering(t, {
    'self-install': [0, { status: 'installed', stable_path: stable, version: '0.2.1' }],
  });
  const result = await setup.placeStable(client(t), 'a'.repeat(64), os.tmpdir(), signal());
  assert.deepEqual(result, { ok: true, placed: { status: 'installed', stablePath: stable, version: '0.2.1' } });
  const call = spawn.mock.calls.find(item => item.arguments[1][0] === 'self-install');
  assert.deepEqual(call.arguments[1], ['self-install', '--manifest-sha256', 'a'.repeat(64), '--json']);
  assert.equal(call.arguments[2].env.PATH, undefined);
});

test('a dry run says what would happen; a foreign CLI may have no known version', async t => {
  const stable = '/home/u/.local/share/guardtrellis/bin/guardtrellis';
  for (const [answer, dryRun, placed] of [
    [{ status: 'would-install', stable_path: stable, version: '0.2.1' }, true, { status: 'would-install', stablePath: stable, version: '0.2.1' }],
    [{ status: 'foreign', stable_path: stable, version: null }, true, { status: 'foreign', stablePath: stable, version: null }],
    [{ status: 'kept', stable_path: stable, version: '9.0.0' }, false, { status: 'kept', stablePath: stable, version: '9.0.0' }],
  ]) {
    const { spawn } = answering(t, { 'self-install': [0, answer] });
    const result = await setup.placeStable(client(t), 'a'.repeat(64), os.tmpdir(), signal(), dryRun);
    assert.deepEqual(result, { ok: true, placed });
    const call = spawn.mock.calls.find(item => item.arguments[1][0] === 'self-install');
    assert.equal(call.arguments[1].includes('--dry-run'), dryRun);
    t.mock.restoreAll();
  }
  for (const [answer, dryRun] of [
    [{ status: 'installed', stable_path: stable, version: '0.2.1' }, true],  // a dry run that wrote
    [{ status: 'would-install', stable_path: stable, version: '0.2.1' }, false],
    [{ status: 'kept', stable_path: stable, version: null }, false],
  ]) {
    answering(t, { 'self-install': [0, answer] });
    const result = await setup.placeStable(client(t), 'a'.repeat(64), os.tmpdir(), signal(), dryRun);
    assert.equal(result.ok, false);
    t.mock.restoreAll();
  }
});

test('a refused or odd self-install answer is a reason, never a path', async t => {
  for (const [answer, reason] of [
    [[1, '', 'guardtrellis self-install: /x is not a link this layout made; move it away\n'], /not a link this layout made/],
    [[0, { status: 'installed', stable_path: 'relative/path', version: '0.2.1' }], /does not understand/],
    [[0, { status: 'surprise', stable_path: '/abs', version: '0.2.1' }], /does not understand/],
    [[0, 'not json\n'], /exited with 0/],
  ]) {
    answering(t, { 'self-install': answer });
    const result = await setup.placeStable(client(t), 'a'.repeat(64), os.tmpdir(), signal());
    assert.equal(result.ok, false);
    assert.match(result.reason, reason);
    t.mock.restoreAll();
  }
});

test('doctor runs with PATH and its warnings become problems; information does not', async t => {
  const saved = process.env.PATH;
  process.env.PATH = '/fictional/bin';
  t.after(() => { process.env.PATH = saved; });
  const { spawn } = answering(t, {
    doctor: [1, { ok: false, checks: [
      { name: 'binary', ok: true, info: false, message: '/x (0.2.1)', fix: null },
      { name: 'copilot hooks', ok: true, info: true, message: 'not installed', fix: null },
      { name: 'copilot binary', ok: false, info: false, message: 'hooks call a binary that is missing: /old', fix: 'reinstall GuardTrellis' },
    ] }],
  });
  const result = await setup.runDoctor(client(t), '/work', signal());
  assert.equal(result.ok, true);
  assert.deepEqual(result.problems, [{ name: 'copilot binary', message: 'hooks call a binary that is missing: /old', fix: 'reinstall GuardTrellis' }]);
  assert.match(result.report, /^warn  copilot binary: hooks call a binary that is missing: \/old -- fix: reinstall GuardTrellis$/m);
  assert.match(result.report, /^info  copilot hooks: not installed$/m);
  const call = spawn.mock.calls.find(item => item.arguments[1][0] === 'doctor');
  assert.deepEqual(call.arguments[1], ['doctor', '--json']);
  assert.equal(call.arguments[2].env.PATH, '/fictional/bin');
  assert.equal(call.arguments[2].cwd, '/work');
});

test('a clean doctor has no problems; a broken one is a reason', async t => {
  answering(t, { doctor: [0, CLEAN_DOCTOR] });
  assert.deepEqual((await setup.runDoctor(client(t), '/work', signal())).problems, []);
  t.mock.restoreAll();
  answering(t, { doctor: [2, '', 'usage: guardtrellis doctor\n'] });
  const broken = await setup.runDoctor(client(t), '/work', signal());
  assert.equal(broken.ok, false);
  assert.match(broken.reason, /usage/);
});
