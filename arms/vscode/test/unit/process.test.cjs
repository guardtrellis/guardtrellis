// Running the binary: no shell, a minimal environment, bounded output, cancellation and a deadline.
'use strict';

const assert = require('node:assert/strict');
const { tmpdir } = require('node:os');
const { test } = require('node:test');
const { fakeSpawn } = require('./helpers/load.cjs');
const { CheckError, childEnvironment, runProcess } = require('../../out/process.js');

function options(signal = new AbortController().signal, overrides = {}) {
  return {
    input: 'fictional input', cwd: tmpdir(), env: { HOME: '/home/fictional' }, timeoutMs: 10_000,
    limits: { stdout: 1_000, stderr: 100 }, signal, ...overrides,
  };
}

function code(expected) {
  return error => error instanceof CheckError && error.code === expected;
}

test('spawns without a shell in the given folder and passes stdin', async t => {
  const { spawn, children } = fakeSpawn(t);
  const running = runProcess('/opt/fictional/guardtrellis', ['check', '--protocol', '1'], options());
  const [command, args, spawnOptions] = spawn.mock.calls[0].arguments;
  assert.equal(command, '/opt/fictional/guardtrellis');
  assert.deepEqual(args, ['check', '--protocol', '1']);
  assert.equal(spawnOptions.shell, false);
  assert.equal(spawnOptions.cwd, tmpdir());
  assert.equal(spawnOptions.windowsHide, true);
  assert.deepEqual(spawnOptions.env, { HOME: '/home/fictional' });
  assert.equal(children[0].input(), 'fictional input');
  children[0].finish(0, 'out\n', 'note\n');
  const result = await running;
  assert.equal(Buffer.from(result.stdout).toString(), 'out\n');
  assert.equal(result.exitCode, 0);
});

test('the child sees only where home, config and temp folders are', () => {
  const env = childEnvironment({
    HOME: '/home/fictional', PATH: '/usr/bin', PYTHONPATH: '/x', GUARDTRELLIS_POLICY: 'audit',
    XDG_STATE_HOME: '/home/fictional/.state', SystemRoot: 'C:\\Windows', NODE_OPTIONS: '--require x',
    TMPDIR: '', LANG: 'bad\0value',
  });
  assert.deepEqual(env, { HOME: '/home/fictional', XDG_STATE_HOME: '/home/fictional/.state', SystemRoot: 'C:\\Windows' });
});

test('output past a limit kills the child', async t => {
  const { children } = fakeSpawn(t);
  for (const [stream, limit] of [['stdout', 1_000], ['stderr', 100]]) {
    const running = runProcess('/opt/fictional/guardtrellis', [], options());
    const child = children.at(-1);
    child[stream].write(Buffer.alloc(limit));
    assert.equal(child.kill.mock.callCount(), 0);
    child[stream].write('x');
    await assert.rejects(running, code('invalid-response'));
    assert.deepEqual(child.kill.mock.calls[0].arguments, ['SIGKILL']);
  }
});

test('cancellation and the deadline kill the child', async t => {
  const { children, spawn } = fakeSpawn(t);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const controller = new AbortController();
  const cancelled = runProcess('/opt/fictional/guardtrellis', [], options(controller.signal));
  controller.abort();
  await assert.rejects(cancelled, code('cancelled'));
  assert.deepEqual(children[0].kill.mock.calls[0].arguments, ['SIGKILL']);
  await assert.rejects(runProcess('/opt/fictional/guardtrellis', [], options(controller.signal)), code('cancelled'));
  assert.equal(spawn.mock.callCount(), 1, 'an aborted signal never spawns');

  const timedOut = runProcess('/opt/fictional/guardtrellis', [], options());
  t.mock.timers.tick(9_999);
  assert.equal(children[1].kill.mock.callCount(), 0);
  t.mock.timers.tick(1);
  await assert.rejects(timedOut, code('timeout'));
  assert.deepEqual(children[1].kill.mock.calls[0].arguments, ['SIGKILL']);
});

test('start failures, crashes and a failed stdin write are failures, never answers', async t => {
  const { children } = fakeSpawn(t);
  const crashed = runProcess('/opt/fictional/guardtrellis', [], options());
  children[0].emit('error', new Error('fictional sensitive detail'));
  await assert.rejects(crashed, error => code('binary-unavailable')(error) && !String(error).includes('sensitive'));

  const killed = runProcess('/opt/fictional/guardtrellis', [], options());
  children[1].finish(null, 'out\n');
  await assert.rejects(killed, code('binary-failure'));

  const unwritten = runProcess('/opt/fictional/guardtrellis', [], options());
  children[2].stdin.emit('error', new Error('EPIPE'));
  children[2].finish(0, 'out\n');
  await assert.rejects(unwritten, code('binary-failure'));
});

test('a child sent nothing may close stdin first', async t => {
  // `version --json` reads no input and can exit before stdin's end is shut: darwin then
  // reports ENOTCONN, which failed the conformance adapter's version probe once on CI.
  const { children } = fakeSpawn(t);
  const probe = runProcess('/opt/fictional/guardtrellis', ['version', '--json'], options(undefined, { input: '' }));
  children[0].stdin.emit('error', new Error('ENOTCONN'));
  children[0].finish(0, 'out\n');
  assert.equal((await probe).exitCode, 0);
});
