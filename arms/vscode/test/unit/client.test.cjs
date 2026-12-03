// The client: version probe once per binary, then `check --protocol 1` with the request on stdin.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { binaryAnswers, fakeSpawn } = require('./helpers/load.cjs');
const { GuardTrellisClient } = require('../../out/client.js');
const { CheckError } = require('../../out/process.js');

function fakeBinary(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-client-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const file = path.join(root, 'guardtrellis');
  fs.writeFileSync(file, 'fictional\n', { mode: 0o755 });
  return file;
}

function request(text) {
  return { text, stage: 'input', profile: 'secrets', formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [] };
}

test('checks through the located binary, probing its version once', async t => {
  const file = fakeBinary(t);
  const { spawn } = fakeSpawn(t, binaryAnswers(sent => ({ action: 'allow', findings: [], text: sent.text })));
  const client = new GuardTrellisClient(async () => ({ path: file, source: 'configured' }));
  const signal = new AbortController().signal;
  assert.deepEqual(await client.check(request('first'), signal), { action: 'allow', findings: [], text: 'first', sdkVersion: '0.2.1' });
  assert.equal((await client.check(request('second'), signal)).text, 'second');
  const calls = spawn.mock.calls.map(call => call.arguments[1]);
  assert.deepEqual(calls, [['version', '--json'], ['check', '--protocol', '1'], ['check', '--protocol', '1']]);
  for (const call of spawn.mock.calls) {
    assert.equal(call.arguments[0], file);
    assert.equal(call.arguments[2].cwd, os.tmpdir());
    assert.equal(call.arguments[2].shell, false);
    assert.equal(call.arguments[2].env.PATH, undefined);
  }
  assert.deepEqual(await client.binary(signal), { path: file, source: 'configured', version: '0.2.1' });
});

test('a binary without protocol 1 is refused before any text is sent', async t => {
  const file = fakeBinary(t);
  const { spawn } = fakeSpawn(t, binaryAnswers(() => assert.fail('no check'), { version: '9.0.0', protocols: [2] }));
  const client = new GuardTrellisClient(async () => ({ path: file, source: 'bundled' }));
  await assert.rejects(client.check(request('fictional'), new AbortController().signal),
    error => error instanceof CheckError && error.code === 'incompatible-binary');
  assert.equal(spawn.mock.callCount(), 1);
});

test('invalid text is refused before the binary is even located', async t => {
  fakeSpawn(t);
  let located = 0;
  const client = new GuardTrellisClient(async () => { located += 1; throw new CheckError('binary-missing'); });
  await assert.rejects(client.check(request('lone \ud800'), new AbortController().signal),
    error => error instanceof CheckError && error.code === 'invalid-input');
  assert.equal(located, 0);
  await assert.rejects(client.check(request('ok'), new AbortController().signal),
    error => error instanceof CheckError && error.code === 'binary-missing');
});

test('run() starts another guardtrellis command in the given folder', async t => {
  const file = fakeBinary(t);
  const { spawn } = fakeSpawn(t, (_command, args, child) => {
    child.finish(0, args[0] === 'version' ? { version: '0.2.1', protocols: [1] } : 'done\n');
  });
  const client = new GuardTrellisClient(async () => ({ path: file, source: 'bundled' }));
  const result = await client.run(['install', 'copilot'], {
    cwd: '/work/project', signal: new AbortController().signal, timeoutMs: 1_000, limits: { stdout: 100, stderr: 100 },
  });
  assert.equal(Buffer.from(result.stdout).toString(), 'done\n');
  assert.equal(spawn.mock.calls[1].arguments[2].cwd, '/work/project');
});

test('a bundled binary is checked against its SHA-256 before it runs, once per file', async t => {
  const file = fakeBinary(t);
  const digest = require('node:crypto').createHash('sha256').update('fictional\n').digest('hex');
  const { spawn } = fakeSpawn(t, binaryAnswers(sent => ({ action: 'allow', findings: [], text: sent.text })));
  const good = new GuardTrellisClient(async () => ({ path: file, source: 'bundled', sha256: digest }));
  assert.equal((await good.check(request('first'), new AbortController().signal)).action, 'allow');
  assert.equal((await good.check(request('second'), new AbortController().signal)).action, 'allow');
  assert.deepEqual(spawn.mock.calls.map(call => call.arguments[1][0]), ['version', 'check', 'check']);

  const bad = new GuardTrellisClient(async () => ({ path: file, source: 'bundled', sha256: 'f'.repeat(64) }));
  await assert.rejects(bad.check(request('x'), new AbortController().signal),
    error => error instanceof CheckError && error.code === 'binary-unverified');
  assert.equal(spawn.mock.callCount(), 3, 'an unverified binary is never started');
});

test('only run(..., { path: true }) passes PATH, for doctor', async t => {
  const file = fakeBinary(t);
  const { spawn } = fakeSpawn(t, (_command, args, child) => {
    child.finish(0, args[0] === 'version' ? { version: '0.2.1', protocols: [1] } : 'done\n');
  });
  const saved = process.env.PATH;
  process.env.PATH = '/fictional/bin';
  t.after(() => { process.env.PATH = saved; });
  const client = new GuardTrellisClient(async () => ({ path: file, source: 'configured' }));
  const options = { cwd: os.tmpdir(), signal: new AbortController().signal, timeoutMs: 1_000, limits: { stdout: 100, stderr: 100 } };
  await client.run(['install', 'copilot'], options);
  await client.run(['doctor', '--json'], { ...options, path: true });
  const env = spawn.mock.calls.map(call => call.arguments[2].env.PATH);
  assert.deepEqual(env, [undefined, undefined, '/fictional/bin']);
});
