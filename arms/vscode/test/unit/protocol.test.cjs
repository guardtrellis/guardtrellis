// The protocol client: requests that fit the schema, tolerant but strict response parsing,
// UTF-16 offsets, and exit codes. Finding codes here are invented: the client must not care.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const { test } = require('node:test');
const protocol = require('../../out/protocol.js');
const { LIMITS } = require('../../out/protocol.generated.js');
const { SCHEMA } = require('../../scripts/generate-protocol-types.cjs');

const { CheckError, encodeRequest, parseResponse, readExchange, validateText } = protocol;

function request(text, settings = {}) {
  return {
    text, stage: 'input', profile: 'secrets',
    formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [], ...settings,
  };
}

function line(packet) {
  return Buffer.from(`${JSON.stringify(packet)}\n`);
}

function packet(action, fields = {}) {
  return { version: 1, sdkVersion: '0.2.1', action, findings: [], ...fields };
}

function code(expected) {
  return error => {
    assert.ok(error instanceof CheckError);
    assert.equal(error.code, expected);
    assert.equal(error.message, expected);
    return true;
  };
}

test('a request is one JSON object with only schema keys', () => {
  const sent = encodeRequest(request('Fictional draft', { schema: undefined, toolName: undefined }));
  assert.deepEqual(JSON.parse(sent), request('Fictional draft'));
  assert.equal(sent.includes('\n'), false);
  assert.throws(() => encodeRequest({ ...request('x'), futureOption: true }), code('invalid-policy-configuration'));
  assert.throws(() => encodeRequest(request('x', { stage: 'fictional' })), code('invalid-policy-configuration'));
  assert.throws(() => encodeRequest(request('x', { profile: 'fictional' })), code('invalid-policy-configuration'));
  assert.throws(() => encodeRequest(request('x', { literals: [''] })), code('invalid-policy-configuration'));
  assert.throws(() => encodeRequest(request('x', { literals: Array(129).fill('a') })), code('invalid-policy-configuration'));
  assert.throws(() => encodeRequest(request('x', { toolName: 'a'.repeat(129) })), code('invalid-policy-configuration'));
  assert.throws(() => encodeRequest(request('x', { schema: [] })), code('invalid-policy-configuration'));
});

test('text must be non-empty valid Unicode; its length is for the SDK to judge', () => {
  // No chunking or trimming here: a document past the protocol's limit goes as it is, and the
  // SDK answers with an error naming the limit.
  validateText('a'.repeat(250_000));
  validateText('😀'.repeat(100_001));
  for (const text of ['', 'lone \ud800 high', 'lone \udc00 low', 'x\udbff']) {
    assert.throws(() => validateText(text), code('invalid-input'));
  }
  assert.equal(JSON.parse(encodeRequest(request('a'.repeat(250_000)))).text.length, 250_000);
  assert.throws(() => encodeRequest(request('x', { schema: { big: 'a'.repeat(3_000_000) } })), code('input-too-large'));
  assert.throws(() => encodeRequest(request('a'.repeat(3_000_001))), code('input-too-large'));
});

test('the largest response the schema allows fits the read limit', () => {
  // Text of at most 100,000 characters, each at most 6 bytes once escaped, plus 256 findings.
  const finding = { code: 'a'.repeat(64), start: Number.MAX_SAFE_INTEGER, end: Number.MAX_SAFE_INTEGER };
  const findings = Buffer.byteLength(JSON.stringify(Array(256).fill(finding)));
  assert.ok(protocol.MAX_RESPONSE_BYTES >= 6 * LIMITS.responseTextMaxLength + findings + 1024);
  const text = '\u0001'.repeat(LIMITS.responseTextMaxLength);
  const raw = line({ version: 1, sdkVersion: '0.2.1', action: 'allow', findings: [], text });
  assert.ok(raw.length <= protocol.MAX_RESPONSE_BYTES);
  assert.equal(parseResponse(raw, text).text, text);
});

test('a draft only with a complete check: bounded text, no incomplete-check code', () => {
  // B16: what the schema refuses, the reader refuses; the extension then shows no draft.
  const text = 'fictional';
  const incomplete = [{ code: 'coverage_partial_fictional', start: 0, end: 0 }];
  for (const raw of [
    line(packet('warn', { text, findings: incomplete })),
    line(packet('redact', { text, findings: [{ code: 'over_cap', start: 0, end: 0 }] })),
    line(packet('allow', { text: 'x'.repeat(LIMITS.responseTextMaxLength + 1) })),
    line(packet('block', { text: null })),
    line(packet('error', { text: null, findings: incomplete })),
  ]) {
    assert.throws(() => parseResponse(raw, text), code('invalid-response'));
  }
  assert.deepEqual(parseResponse(line(packet('error', { findings: incomplete })), text).findings, incomplete);
  assert.equal(parseResponse(line(packet('allow', { text: '😀'.repeat(LIMITS.responseTextMaxLength) })), text).action, 'allow');
});

test('no draft beside any code the schema says makes a check incomplete', () => {
  // B16: each of $defs.incompleteCode.examples, on each accepted action; error carries it.
  const { examples } = JSON.parse(fs.readFileSync(SCHEMA, 'utf8')).$defs.incompleteCode;
  const text = 'fictional';
  for (const name of examples) {
    const findings = [{ code: name, start: 0, end: 0 }];
    for (const action of ['allow', 'warn', 'redact']) {
      assert.throws(() => parseResponse(line(packet(action, { text, findings })), text), code('invalid-response'), name);
    }
    assert.deepEqual(parseResponse(line(packet('error', { findings })), text).findings, findings);
  }
});

test('unknown finding codes and unknown response keys are tolerated', () => {
  const text = 'fictional text';
  const result = parseResponse(line(packet('block', {
    findings: [{ code: 'zz_future_detector', start: 0, end: 9, extra: 1 }], futureKey: 'ignored',
  })), text);
  assert.deepEqual(result, {
    action: 'block', findings: [{ code: 'zz_future_detector', start: 0, end: 9 }], sdkVersion: '0.2.1',
  });
  const warned = parseResponse(line(packet('warn', { text, findings: [{ code: 'another_new_code', start: 0, end: 0 }] })), text);
  assert.equal(warned.text, text);
  assert.deepEqual(warned.findings, [{ code: 'another_new_code', start: 0, end: 0 }]);
});

test('offsets are UTF-16 code units, as VS Code ranges use', () => {
  // Two astral characters first: four UTF-16 units before the span.
  const text = '😀😀 fictional';
  const result = parseResponse(line(packet('block', { findings: [{ code: 'fictional_code', start: 5, end: 14 }] })), text);
  assert.equal(text.slice(result.findings[0].start, result.findings[0].end), 'fictional');
  // A span that ends inside a surrogate pair, or runs past the text, is refused.
  for (const [start, end] of [[0, 1], [1, 2], [0, text.length + 1], [3, 2], [-1, 2], [0.5, 2]]) {
    assert.throws(
      () => parseResponse(line(packet('block', { findings: [{ code: 'fictional_code', start, end }] })), text),
      code('invalid-response'),
    );
  }
});

test('malformed responses are refused', () => {
  const text = 'fictional';
  const allow = packet('allow', { text });
  for (const raw of [
    line({ ...allow, version: 2 }),
    line({ ...allow, sdkVersion: 'not a version' }),
    line({ ...allow, action: 'fictional' }),
    line({ ...allow, findings: {} }),
    line({ ...allow, findings: Array(257).fill({ code: 'fictional_code', start: 0, end: 0 }) }),
    line({ ...allow, findings: [{ code: 'Upper', start: 0, end: 0 }] }),
    line({ ...allow, findings: [{ code: 'fictional_code', start: '0', end: 0 }] }),
    line({ ...allow, findings: [null] }),
    line(packet('allow')),
    line(packet('block', { text })),
    line(packet('error', { text: '' })),
    line([allow]),
    Buffer.from(JSON.stringify(allow)),
    Buffer.from(`${JSON.stringify(allow)}\n\n`),
    Buffer.from(`${JSON.stringify(allow, null, 1)}\n`),
    Buffer.from(JSON.stringify(allow).replace('"action":"allow"', '"action":"block","action":"allow"') + '\n'),
    Buffer.from([0xff, 0x0a]),
    Buffer.from('not json\n'),
  ]) {
    assert.throws(() => parseResponse(raw, text), code('invalid-response'));
  }
});

test('exit codes: 0 answers, 2 with a response is a refusal, anything else fails', () => {
  const text = 'fictional';
  const ok = { stdout: line(packet('allow', { text })), stderr: Buffer.from('diagnostics are ignored\n'), exitCode: 0 };
  assert.equal(readExchange(ok, text).action, 'allow');
  const refused = {
    stdout: line(packet('error', { findings: [{ code: 'fictional_refusal', start: 0, end: 0 }] })),
    stderr: Buffer.alloc(0), exitCode: 2,
  };
  assert.deepEqual(readExchange(refused, text).findings, [{ code: 'fictional_refusal', start: 0, end: 0 }]);
  assert.throws(() => readExchange({ ...refused, stdout: line(packet('allow', { text })) }, text), code('invalid-response'));
  assert.throws(() => readExchange({ stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), exitCode: 2 }, text), code('binary-failure'));
  assert.throws(() => readExchange({ ...ok, exitCode: 1 }, text), code('binary-failure'));
  assert.throws(() => readExchange({ ...ok, exitCode: 3 }, text), code('binary-failure'));
});

test('a check error never carries the text it was about', () => {
  const secretish = 'fictional sensitive draft';
  try {
    parseResponse(Buffer.from(`${secretish}\n`), secretish);
    assert.fail('expected a refusal');
  } catch (error) {
    assert.equal(String(error).includes(secretish), false);
    assert.equal(JSON.stringify(error).includes(secretish), false);
  }
});
