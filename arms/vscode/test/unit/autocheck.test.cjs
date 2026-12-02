// Automatic checks: debounced, size-limited, secrets by default, stale runs cancelled, at most
// two at a time, and diagnostics that name finding codes, never the text.
'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const { test } = require('node:test');
const { load, OUT } = require('./helpers/load.cjs');
const { createDocument, Uri } = require('./helpers/vscode-mock.cjs');

const flush = () => new Promise(resolve => setImmediate(resolve));

function setup(t, settings = {}) {
  const { module: autocheck, mock } = load(t, 'autocheck');
  const { CheckError } = require(path.join(OUT, 'protocol.js'));
  const calls = [];
  const unavailable = [];
  const current = { enabled: true, policy: 'secrets', maxFileSize: 1_000_000, ...settings };
  const deps = {
    settings: () => current,
    unavailable: error => unavailable.push(error.code),
    check: (request, signal) => new Promise((resolve, reject) => {
      const call = { request, signal, resolve, reject };
      signal.addEventListener('abort', () => reject(new CheckError('cancelled')), { once: true });
      calls.push(call);
    }),
  };
  const collection = mock.api.languages.createDiagnosticCollection('guardtrellis');
  const checker = new autocheck.AutoChecker(collection, deps);
  t.after(() => checker.dispose());
  t.mock.timers.enable({ apis: ['setTimeout'] });
  return { autocheck, mock, checker, calls, unavailable, current, CheckError, diagnostics: mock.state.diagnostics };
}

function doc(text, scheme = 'file', name = `/work/${Math.random()}.txt`) {
  return createDocument({ uri: new Uri(scheme, name), text });
}

function answer(call, action, findings = [], extra = {}) {
  const accepted = ['allow', 'warn', 'redact'].includes(action);
  call.resolve({ action, findings, sdkVersion: '0.2.1', ...(accepted ? { text: call.request.text } : {}), ...extra });
}

test('checks are debounced: 500 ms after the last change', async t => {
  const { checker, calls } = setup(t);
  const document = doc('fictional text');
  checker.schedule(document);
  t.mock.timers.tick(400);
  checker.schedule(document);
  t.mock.timers.tick(499);
  assert.equal(calls.length, 0);
  t.mock.timers.tick(1);
  assert.equal(calls.length, 1);
});

test('secrets only by default; privacy when the user opts in', async t => {
  const { checker, calls, current } = setup(t);
  checker.schedule(doc('fictional text'));
  t.mock.timers.tick(500);
  assert.deepEqual(calls[0].request, {
    text: 'fictional text', stage: 'input', profile: 'secrets',
    formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [],
  });
  current.policy = 'privacy';
  checker.schedule(doc('more text'));
  t.mock.timers.tick(500);
  assert.equal(calls[1].request.profile, 'privacy');
});

test('findings become diagnostics with codes, UTF-16 ranges and no text', async t => {
  const { checker, calls, diagnostics, mock } = setup(t);
  const value = 'FICTIONALVALUE';
  const document = doc(`😀 line one\nkey = ${value}\n`);
  checker.schedule(document);
  t.mock.timers.tick(500);
  const start = document.text.indexOf(value);
  answer(calls[0], 'block', [
    { code: 'zz_future_detector', start, end: start + value.length },
    { code: 'positionless_code', start: 0, end: 0 },
  ]);
  await flush();
  const list = diagnostics.get(document.uri.toString());
  assert.equal(list.length, 2);
  const located = list.find(item => item.code === 'zz_future_detector');
  assert.deepEqual([located.range.start.line, located.range.start.character], [1, 6]);
  assert.deepEqual([located.range.end.line, located.range.end.character], [1, 6 + value.length]);
  assert.equal(located.severity, mock.api.DiagnosticSeverity.Error);
  assert.equal(located.source, 'GuardTrellis');
  for (const item of list) {
    assert.equal(item.message.includes(value), false);
    assert.match(item.message, /^GuardTrellis: [a-z_]+ \(blocked\)$/);
  }
  const positionless = list.find(item => item.code === 'positionless_code');
  assert.deepEqual([positionless.range.start.line, positionless.range.end.character], [0, 0]);
});

test('severity follows the action', async t => {
  const { checker, calls, diagnostics, mock } = setup(t);
  const severities = {};
  for (const action of ['block', 'redact', 'warn', 'allow']) {
    const document = doc('abc');
    checker.schedule(document);
    t.mock.timers.tick(500);
    answer(calls.at(-1), action, [{ code: 'fictional_code', start: 0, end: 3 }]);
    await flush();
    severities[action] = diagnostics.get(document.uri.toString())[0].severity;
  }
  const { Error, Warning, Information } = mock.api.DiagnosticSeverity;
  assert.deepEqual(severities, { block: Error, redact: Warning, warn: Warning, allow: Information });
});

test('a newer change cancels the stale run, whose answer is dropped', async t => {
  const { checker, calls, diagnostics } = setup(t);
  const document = doc('first version');
  checker.schedule(document);
  t.mock.timers.tick(500);
  document.edit('second version');
  checker.schedule(document);
  assert.equal(calls[0].signal.aborted, true);
  answer(calls[0], 'block', [{ code: 'stale_code', start: 0, end: 5 }]);
  t.mock.timers.tick(500);
  assert.equal(calls[1].request.text, 'second version');
  answer(calls[1], 'allow');
  await flush();
  assert.deepEqual(diagnostics.get(document.uri.toString()), []);
});

test('an answer for an older version of the document is dropped', async t => {
  const { checker, calls, diagnostics } = setup(t);
  const document = doc('first version');
  checker.schedule(document);
  t.mock.timers.tick(500);
  document.edit('edited before the answer came');
  answer(calls[0], 'block', [{ code: 'stale_code', start: 0, end: 5 }]);
  await flush();
  assert.equal(diagnostics.has(document.uri.toString()), false);
});

test('at most two checks run at once; the rest wait their turn', async t => {
  const { checker, calls } = setup(t);
  const documents = Array.from({ length: 5 }, (_, index) => doc(`document ${index}`));
  documents.forEach(document => checker.schedule(document));
  t.mock.timers.tick(500);
  assert.equal(calls.length, 2);
  assert.equal(checker.runningCount, 2);
  answer(calls[0], 'allow');
  await flush();
  assert.equal(calls.length, 3);
  answer(calls[1], 'allow');
  answer(calls[2], 'allow');
  await flush();
  assert.equal(calls.length, 5);
  answer(calls[3], 'allow');
  answer(calls[4], 'allow');
  await flush();
  assert.equal(checker.runningCount, 0);
});

test('files over the size limit (UTF-8 bytes) are skipped and lose old diagnostics', async t => {
  const { checker, calls, diagnostics, current } = setup(t, { maxFileSize: 10 });
  const document = doc('ü'.repeat(6)); // 6 characters, 12 UTF-8 bytes
  diagnostics.set(document.uri.toString(), ['old']);
  checker.schedule(document);
  t.mock.timers.tick(500);
  await flush();
  assert.equal(calls.length, 0);
  assert.equal(diagnostics.has(document.uri.toString()), false);
  current.maxFileSize = 12;
  checker.schedule(document);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 1);
});

test('the default limit is 1 MB', t => {
  const { autocheck } = setup(t);
  assert.equal(autocheck.DEFAULT_MAX_FILE_SIZE, 1_000_000);
  assert.equal(autocheck.DEBOUNCE_MS, 500);
  assert.equal(autocheck.MAX_CONCURRENT, 2);
});

test('only file and untitled documents are checked; disabled means none', async t => {
  const { checker, calls, current, diagnostics } = setup(t);
  for (const scheme of ['git', 'output', 'guardtrellis-preview', 'guardtrellis-setup', 'vscode-userdata']) {
    checker.schedule(doc('fictional', scheme));
  }
  checker.schedule(doc('fictional', 'untitled'));
  t.mock.timers.tick(500);
  assert.equal(calls.length, 1);
  current.enabled = false;
  const disabled = doc('fictional');
  diagnostics.set(disabled.uri.toString(), ['old']);
  checker.schedule(disabled);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 1);
  assert.equal(diagnostics.has(disabled.uri.toString()), false);
});

test('a missing binary pauses checks and is reported once, until reset', async t => {
  const { checker, calls, unavailable, CheckError } = setup(t);
  const first = doc('one');
  const second = doc('two');
  checker.schedule(first);
  checker.schedule(second);
  t.mock.timers.tick(500);
  calls[0].reject(new CheckError('binary-missing'));
  await flush();
  assert.deepEqual(unavailable, ['binary-missing']);
  calls[1].reject(new CheckError('binary-missing'));
  await flush();
  checker.schedule(doc('three'));
  t.mock.timers.tick(500);
  assert.equal(calls.length, 2, 'paused');
  checker.reset();
  checker.schedule(doc('four'));
  t.mock.timers.tick(500);
  assert.equal(calls.length, 3);
});

test('a failed check of one document says so in its diagnostics, without text', async t => {
  const { checker, calls, diagnostics, CheckError } = setup(t);
  const document = doc('fictional sensitive text');
  checker.schedule(document);
  t.mock.timers.tick(500);
  calls[0].reject(new CheckError('timeout'));
  await flush();
  const [failure] = diagnostics.get(document.uri.toString());
  assert.match(failure.message, /could not check this file \(timeout\)/);
  assert.equal(failure.message.includes('sensitive'), false);

  const errored = doc('another');
  checker.schedule(errored);
  t.mock.timers.tick(500);
  answer(calls[1], 'error', [{ code: 'fictional_failure', start: 0, end: 0 }]);
  await flush();
  const list = diagnostics.get(errored.uri.toString());
  assert.match(list[0].message, /could not check this file/);
  assert.equal(list[1].code, 'fictional_failure');
});

test('closing a document cancels its check and clears its diagnostics', async t => {
  const { checker, calls, diagnostics } = setup(t);
  const document = doc('fictional');
  checker.schedule(document);
  t.mock.timers.tick(500);
  diagnostics.set(document.uri.toString(), ['old']);
  checker.forget(document.uri);
  assert.equal(calls[0].signal.aborted, true);
  assert.equal(diagnostics.has(document.uri.toString()), false);
});

test('large files go in overlapping chunks within the protocol limit, mapped back to the file', async t => {
  const { checker, calls, diagnostics } = setup(t);
  const text = Array.from({ length: 13_000 }, (_, index) => `fictional line ${index}\n`).join('');
  assert.ok(text.length > 250_000);
  const document = doc(text);
  checker.schedule(document);
  t.mock.timers.tick(500);
  const target = 200_003;
  for (let index = 0; calls.length > index; index++) {
    const call = calls[index];
    const offset = text.indexOf(call.request.text);
    assert.ok(call.request.text.length <= 100_000);
    const local = target - offset;
    const findings = local >= 0 && local + 5 <= call.request.text.length
      ? [{ code: 'fictional_code', start: local, end: local + 5 }] : [];
    answer(call, findings.length ? 'block' : 'allow', findings);
    await flush();
  }
  assert.ok(calls.length >= 3);
  const list = diagnostics.get(document.uri.toString());
  assert.equal(list.length, 1, 'the same finding in two overlapping chunks is reported once');
  assert.equal(document.offsetAt(list[0].range.start), target);
});

test('chunks: bounded, overlapping, covering, ending at lines, never splitting a pair', t => {
  const { autocheck } = setup(t);
  assert.deepEqual(autocheck.chunkSpans('short'), [{ start: 0, end: 5 }]);
  const astral = '😀'.repeat(150_000) + 'x';
  const spans = autocheck.chunkSpans(astral, 1_000, 100);
  assert.equal(spans[0].start, 0);
  assert.equal(spans.at(-1).end, astral.length);
  for (let index = 0; index < spans.length; index++) {
    const { start, end } = spans[index];
    assert.ok(end - start <= 1_000);
    assert.equal(/^[\udc00-\udfff]/.test(astral.slice(start)), false, 'starts inside a pair');
    assert.equal(/[\ud800-\udbff]$/.test(astral.slice(start, end)), false, 'ends inside a pair');
    if (index > 0) {
      assert.ok(spans[index - 1].end - start >= 99, 'overlaps the previous chunk');
    }
  }
  const lines = 'abcdefghi\n'.repeat(500);
  for (const { end } of autocheck.chunkSpans(lines, 1_000, 100).slice(0, -1)) {
    assert.equal(lines[end - 1], '\n');
  }
  assert.throws(() => autocheck.chunkSpans('x', 100, 50), RangeError);
});

test('merging keeps distinct findings and the strongest action of duplicates', t => {
  const { autocheck } = setup(t);
  const merged = autocheck.mergeFindings([
    { offset: 0, result: { action: 'redact', findings: [{ code: 'a_code', start: 5, end: 9 }, { code: 'b_code', start: 0, end: 0 }] } },
    { offset: 4, result: { action: 'block', findings: [{ code: 'a_code', start: 1, end: 6 }, { code: 'b_code', start: 0, end: 0 }, { code: 'a_code', start: 20, end: 22 }] } },
  ]);
  assert.deepEqual(merged, [
    { code: 'b_code', start: 0, end: 0, action: 'block' },
    { code: 'a_code', start: 5, end: 10, action: 'block' },
    { code: 'a_code', start: 24, end: 26, action: 'block' },
  ]);
});
