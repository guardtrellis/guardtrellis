// Automatic checks: debounced, size-limited, secrets by default, stale runs cancelled, at most
// two at a time, the whole document in one request, and diagnostics that name finding codes,
// never the text. A file that was not checked never looks clean.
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
  const trust = { value: true };
  const deps = {
    settings: () => current,
    trusted: () => trust.value,
    unavailable: error => {
      unavailable.push(error.code);
      return 'the GuardTrellis binary is missing';
    },
    check: (request, signal, uri) => new Promise((resolve, reject) => {
      const call = { request, signal, uri, resolve, reject };
      signal.addEventListener('abort', () => reject(new CheckError('cancelled')), { once: true });
      calls.push(call);
    }),
  };
  const collection = mock.api.languages.createDiagnosticCollection('guardtrellis');
  const checker = new autocheck.AutoChecker(collection, deps);
  t.after(() => checker.dispose());
  t.mock.timers.enable({ apis: ['setTimeout'] });
  return { autocheck, mock, checker, calls, unavailable, current, trust, CheckError, diagnostics: mock.state.diagnostics };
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
  // An automatic check of a file's content: inline markers never hide its findings.
  assert.deepEqual(calls[0].request, {
    text: 'fictional text', stage: 'retrieval', profile: 'secrets',
    formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [], automatic: true,
  });
  current.policy = 'privacy';
  checker.schedule(doc('more text'));
  t.mock.timers.tick(500);
  assert.equal(calls[1].request.profile, 'privacy');
});

test('the whole document goes in one request, up to the protocol limit; an SDK error shows', async t => {
  const { checker, calls, diagnostics, mock } = setup(t);
  const text = 'fictional line\n'.repeat(6_000); // 90,000 characters, one request
  const document = doc(text);
  checker.schedule(document);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].request.text, text);
  assert.equal(calls[0].uri, document.uri, 'checked in the document\'s own folder');
  answer(calls[0], 'error', [{ code: 'fictional_limit_code', start: 0, end: 0 }]);
  await flush();
  const [shown] = diagnostics.get(document.uri.toString());
  assert.equal(shown.severity, mock.api.DiagnosticSeverity.Warning);
  assert.equal(shown.message, 'GuardTrellis could not check this file (fictional_limit_code).');
  assert.equal(shown.code, 'not-checked');
});

test('findings become diagnostics with codes at the finding\'s start, zero width, no text', async t => {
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
  assert.equal(located.range.isEmpty, true, 'the flagged value is never the diagnostic\'s range');
  assert.equal(located.severity, mock.api.DiagnosticSeverity.Warning);
  assert.equal(located.source, 'GuardTrellis');
  for (const item of list) {
    assert.equal(item.message.includes(value), false);
    assert.match(item.message, /^GuardTrellis: [a-z_]+ \(blocked\)$/);
  }
  const positionless = list.find(item => item.code === 'positionless_code');
  assert.deepEqual([positionless.range.start.line, positionless.range.end.character], [0, 0]);
});

test('severity follows the action, never Error', async t => {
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
  const { Warning, Information } = mock.api.DiagnosticSeverity;
  assert.deepEqual(severities, { block: Warning, redact: Information, warn: Information, allow: Information });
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

test('a file over the size limit (UTF-8 bytes) says it was not checked', async t => {
  const { checker, calls, diagnostics, current, mock } = setup(t, { maxFileSize: 10 });
  const document = doc('ü'.repeat(6)); // 6 characters, 12 UTF-8 bytes
  checker.schedule(document);
  t.mock.timers.tick(500);
  await flush();
  assert.equal(calls.length, 0);
  const [notice] = diagnostics.get(document.uri.toString());
  assert.equal(notice.severity, mock.api.DiagnosticSeverity.Information);
  assert.equal(notice.code, 'not-checked');
  assert.match(notice.message, /did not check this file: it is larger than 10 bytes \(guardtrellis\.autoCheck\.maxFileSize\)/);
  current.maxFileSize = 12;
  checker.schedule(document);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 1);
});

test('text past the protocol limit (100,000 characters) is not sent and says so, whatever the setting', async t => {
  const { checker, calls, diagnostics, mock } = setup(t, { maxFileSize: 5_000_000 });
  const cases = [
    ['a'.repeat(100_000), true],
    ['a'.repeat(100_001), false], // the binary would answer text_limit_exceeded
    ['\u{1F600}'.repeat(100_000), true], // 100,000 code points: 200,000 UTF-16 units, 400,000 bytes
    ['\u{1F600}'.repeat(100_001), false],
  ];
  for (const [text, sent] of cases) {
    const document = doc(text);
    const before = calls.length;
    checker.schedule(document);
    t.mock.timers.tick(500);
    await flush();
    assert.equal(calls.length - before, sent ? 1 : 0, `${text.length} UTF-16 units`);
    if (sent) {
      answer(calls.at(-1), 'allow');
      await flush();
      continue;
    }
    const [notice] = diagnostics.get(document.uri.toString());
    assert.equal(notice.severity, mock.api.DiagnosticSeverity.Information);
    assert.equal(notice.code, 'not-checked');
    assert.match(notice.message, /did not check this file: it is longer than 100000 characters/);
  }
});

test('the defaults: 400,000 bytes (the protocol limit), 500 ms, two at once', t => {
  const { autocheck } = setup(t);
  assert.equal(autocheck.DEFAULT_MAX_FILE_SIZE, 400_000);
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

test('nothing is checked in an untrusted workspace', async t => {
  const { checker, calls, trust, diagnostics } = setup(t);
  trust.value = false;
  const document = doc('fictional');
  checker.schedule(document);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 0);
  assert.equal(diagnostics.has(document.uri.toString()), false);
  trust.value = true;
  checker.schedule(document);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 1);
});

test('a missing binary pauses checks and every file says it was not checked, until reset', async t => {
  const { checker, calls, unavailable, CheckError, diagnostics } = setup(t);
  const first = doc('one');
  const second = doc('two');
  checker.schedule(first);
  checker.schedule(second);
  t.mock.timers.tick(500);
  calls[0].reject(new CheckError('binary-missing'));
  await flush();
  assert.deepEqual(unavailable, ['binary-missing']);
  assert.equal(checker.pausedReason, 'the GuardTrellis binary is missing');
  calls[1].reject(new CheckError('binary-missing'));
  await flush();
  assert.deepEqual(unavailable, ['binary-missing'], 'reported once');
  const third = doc('three');
  checker.schedule(third);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 2, 'paused');
  for (const document of [first, second, third]) {
    const [notice] = diagnostics.get(document.uri.toString());
    assert.equal(notice.message, 'GuardTrellis did not check this file: the GuardTrellis binary is missing.');
  }
  checker.reset();
  assert.equal(checker.pausedReason, undefined);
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
  assert.equal(failure.message, 'GuardTrellis could not check this file: the check timed out.');
  assert.equal(failure.message.includes('sensitive'), false);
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

test('the arm holds no chunking: nothing splits a document', t => {
  const { autocheck } = setup(t);
  assert.equal(autocheck.chunkSpans, undefined);
  assert.equal(autocheck.mergeFindings, undefined);
  const source = require('node:fs').readFileSync(path.join(OUT, 'autocheck.js'), 'utf8');
  assert.doesNotMatch(source, /OVERLAP|chunk/i);
});
