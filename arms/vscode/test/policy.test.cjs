const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { PassThrough } = require('node:stream');
const { test } = require('node:test');
const { checkPolicy } = require('../out/policy.js');
const { CheckError } = require('../out/runtime.js');

const pythonPath = join(tmpdir(), process.platform === 'win32' ? 'python.exe' : 'python');
const bridge = join(__dirname, '..', 'runtime', 'policy.py');
const email = 'mira@example.org';
const syntheticSecret = '-----BEGIN PRIVATE KEY-----\nFICTIONAL FIXTURE\n-----END PRIVATE KEY-----';

function request(text, settings = {}) {
  return {
    text, stage: 'input', profile: 'privacy',
    formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [],
    ...settings,
  };
}

function policy(text, signal = new AbortController().signal, settings) {
  return checkPolicy(pythonPath, bridge, request(text, settings), signal);
}

function assertCode(error, code) {
  assert.ok(error instanceof CheckError);
  assert.equal(error.code, code);
  assert.equal(error.message, code);
  assert.equal(error.cause, undefined);
  return true;
}

function packet(action, fields = {}) {
  return { version: 1, sdkVersion: '0.2.1', action, findings: [], ...fields };
}

function fakeChild(t) {
  const children = [];
  const spawn = t.mock.method(childProcess, 'spawn', () => {
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = t.mock.fn(() => true);
    child.finish = (exit, response, errors = '') => {
      child.stdout.end(typeof response === 'string' || Buffer.isBuffer(response)
        ? response : JSON.stringify(response) + '\n');
      child.stderr.end(errors);
      child.emit('close', exit);
    };
    children.push(child);
    return child;
  });
  return { spawn, children };
}

test('passes bounded UTF-8 JSON over stdin in isolated mode', async (t) => {
  const { spawn, children } = fakeChild(t);
  const text = '\ufeffFictional draft\r\nこんにちは 😀\n';
  const settings = { stage: 'output', profile: 'audit', stripeKeys: true };
  const result = policy(text, undefined, settings);
  const [executable, args, options] = spawn.mock.calls[0].arguments;
  const [child] = children;
  assert.equal(executable, pythonPath);
  assert.deepEqual(args, ['-I', bridge]);
  assert.equal(options.shell, false);
  assert.equal(options.cwd, tmpdir());
  assert.equal(options.env.PYTHONPATH, undefined);
  assert.deepEqual(child.stdin.read(), Buffer.from(JSON.stringify(request(text, settings))));
  assert.ok(child.stdin.writableEnded);
  child.finish(0, packet('allow', { text }));
  assert.deepEqual(await result, { action: 'allow', findings: [], text });
});

test('keeps concurrent checked results separate and validates UTF-16 spans', async (t) => {
  const { children } = fakeChild(t);
  const redacted = policy('😀 ' + email);
  const blocked = policy(syntheticSecret);
  const secrets = [{ code: 'secret_private_key', start: 0, end: syntheticSecret.length }];
  const personal = [{ code: 'pii_email', start: 3, end: 3 + email.length }];
  children[1].finish(0, packet('block', { findings: secrets }));
  children[0].finish(0, packet('redact', { findings: personal, text: '😀 [PII]' }));
  assert.deepEqual(await blocked, { action: 'block', findings: secrets });
  assert.deepEqual(await redacted, { action: 'redact', text: '😀 [PII]', findings: personal });
});

test('rejects invalid or oversized input and nonabsolute interpreters before spawning', async (t) => {
  const { spawn } = fakeChild(t);
  for (const [text, code] of [
    ['', 'invalid-input'],
    ['hi \ud800', 'invalid-input'],
    ['a'.repeat(100_001), 'input-too-large'],
    ['😀'.repeat(100_001), 'input-too-large'],
  ]) {
    await assert.rejects(policy(text), error => assertCode(error, code));
  }
  await assert.rejects(policy('Fictional', undefined, { schema: { oversize: 'a'.repeat(3_000_000) } }),
    error => assertCode(error, 'input-too-large'));
  await assert.rejects(checkPolicy('python', bridge, request('Fictional'), new AbortController().signal),
    error => assertCode(error, 'invalid-runtime-path'));
  assert.equal(spawn.mock.callCount(), 0);
});

test('rejects malformed records, leaked payloads and mismatched checked text', async (t) => {
  const { children } = fakeChild(t);
  const text = '😀 fictional draft';
  const allow = packet('allow', { text });
  const finding = { code: 'pii_email', start: 3, end: text.length };
  for (const [exit, response, code] of [
    [0, { ...allow, text: 'fictional' }, 'invalid-response'],
    [0, { ...allow, version: 2 }, 'invalid-response'],
    [0, { ...allow, sdkVersion: '0.1.9' }, 'incompatible-runtime'],
    [0, packet('block', { text, findings: [finding] }), 'invalid-response'],
    [0, packet('block', { findings: [{ ...finding, code: 'fictional_raw_value' }] }), 'invalid-response'],
    [0, packet('error', { text: '', findings: [finding] }), 'invalid-response'],
    [0, packet('redact', { text, findings: [finding] }), 'invalid-response'],
    [0, packet('redact', { text: '😀 [PII] draft', findings: [finding] }), 'invalid-response'],
    [0, packet('redact', { text: '[PII]', findings: [{ ...finding, start: 1 }] }), 'invalid-response'],
    [0, packet('warn', { text, findings: [{ ...finding, code: 'invisible_control' }] }), 'invalid-response'],
    [0, JSON.stringify(allow).replace('"action":"allow"', '"action":"block","action":"allow"') + '\n', 'invalid-response'],
    [0, JSON.stringify(allow), 'invalid-response'],
    [0, Buffer.from([0xff]), 'invalid-response'],
    [3, allow, 'runtime-failure'],
    [null, allow, 'runtime-failure'],
  ]) {
    const result = policy(text);
    children.at(-1).finish(exit, response);
    await assert.rejects(result, error => assertCode(error, code));
  }
});

test('sanitizes missing runtime, spawn faults and a failed stdin write', async (t) => {
  const { children } = fakeChild(t);
  const missing = policy(email);
  children[0].finish(1, '', 'runtime_unavailable\n');
  await assert.rejects(missing, error => assertCode(error, 'runtime-unavailable'));

  const incompatible = policy(email);
  children[1].finish(3, '', 'runtime_incompatible\n');
  await assert.rejects(incompatible, error => assertCode(error, 'incompatible-runtime'));

  const crashed = policy(email);
  children[2].emit('error', new Error(email));
  await assert.rejects(crashed, error => assertCode(error, 'runtime-unavailable'));

  const failed = policy(email);
  children[3].stdin.emit('error', new Error(email));
  children[3].finish(0, packet('allow', { text: email }));
  await assert.rejects(failed, error => assertCode(error, 'runtime-failure'));
});

test('kills the child when either output stream exceeds its cap', async (t) => {
  const { children } = fakeChild(t);
  for (const [stream, limit] of [['stdout', 1_000_000], ['stderr', 128 * 1024]]) {
    const result = policy('Fictional draft');
    const child = children.at(-1);
    child[stream].write(Buffer.alloc(limit));
    assert.equal(child.kill.mock.callCount(), 0);
    child[stream].write('x');
    await assert.rejects(result, error => assertCode(error, 'invalid-response'));
    assert.deepEqual(child.kill.mock.calls[0].arguments, ['SIGKILL']);
  }
});

test('cancels an in-flight check and enforces the subprocess deadline', async (t) => {
  const { children, spawn } = fakeChild(t);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const controller = new AbortController();
  const cancelled = policy('Fictional draft', controller.signal);
  controller.abort();
  await assert.rejects(cancelled, error => assertCode(error, 'cancelled'));
  assert.deepEqual(children[0].kill.mock.calls[0].arguments, ['SIGKILL']);
  children[0].emit('close', 0);
  await assert.rejects(policy('Fictional draft', controller.signal), error => assertCode(error, 'cancelled'));
  assert.equal(spawn.mock.callCount(), 1);

  const timedOut = policy('Fictional draft');
  t.mock.timers.tick(9_999);
  assert.equal(children[1].kill.mock.callCount(), 0);
  t.mock.timers.tick(1);
  await assert.rejects(timedOut, error => assertCode(error, 'timeout'));
  assert.deepEqual(children[1].kill.mock.calls[0].arguments, ['SIGKILL']);
});

test('checks all profiles with the pinned runtime and verifies exact checked text', {
  skip: process.env.GUARDTRELLIS_TEST_PYTHON ? false : 'Set GUARDTRELLIS_TEST_PYTHON to the pinned SDK interpreter',
}, async () => {
  const python = process.env.GUARDTRELLIS_TEST_PYTHON;
  const signal = new AbortController().signal;
  const check = (text, settings) => checkPolicy(python, bridge, request(text, settings), signal);
  const clean = '\ufeffFictional draft\r\nПривет 😀\n';
  assert.deepEqual(await check(clean), { action: 'allow', text: clean, findings: [] });
  assert.equal((await check('😀 123-45-6789@example.org')).text, '😀 [PII]');
  assert.equal((await check('Email ' + email + ' or +1 (202) 555-0123.', {
    stage: 'retrieval', formattedPhones: true,
  })).text, 'Email [PII] or [PII].');
  for (const secret of [syntheticSecret, 'ghp_' + 'A'.repeat(36), 'github_pat_' + 'A'.repeat(82), 'AKIA' + 'A'.repeat(16)]) {
    const result = await check(email + '\n' + secret);
    assert.equal(result.action, 'block');
    assert.equal(result.text, undefined);
  }
  assert.equal((await check((email + ' ').repeat(257))).action, 'error');
  assert.equal((await check('fictional internal marker', {
    stage: 'output', profile: 'secrets', literals: ['internal marker'],
  })).action, 'block');
  const marked = 'draft\u200b';
  const warning = await check(marked, { profile: 'audit' });
  assert.equal(warning.action, 'warn');
  assert.equal(warning.text, marked);
  assert.equal((await check('{"ok":true}', { profile: 'json' })).action, 'allow');
  assert.equal((await check('{"ok":true,"ok":false}', { profile: 'json' })).action, 'block');
  const schema = { type: 'object', required: ['topic'], properties: { topic: { type: 'string' } } };
  assert.equal((await check('{"topic":"review"}', {
    stage: 'tool', profile: 'tool', toolName: 'draft', allowedToolName: 'draft', schema,
  })).action, 'allow');
  assert.equal((await check('{"topic":1}', {
    stage: 'tool', profile: 'tool', toolName: 'draft', allowedToolName: 'draft', schema,
  })).action, 'block');
  assert.equal((await check('{"topic":"review"}', {
    stage: 'tool', profile: 'tool', toolName: 'other', allowedToolName: 'draft', schema,
  })).action, 'block');
});
