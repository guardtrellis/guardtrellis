// The conformance adapter fails a case when the binary's answer breaks the protocol: the
// suite's protocol cases then hold the extension's client, not only the binary.
'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const ADAPTER = path.resolve(__dirname, '..', 'conformance-adapter.cjs');
const posixOnly = { skip: process.platform === 'win32' ? 'fake binaries here are POSIX scripts' : false };

// A fake guardtrellis written in Node: version --json, then one canned check answer. Like the
// real one, version reads no input; it ends without process.exit, which can drop a pipe write.
function fakeBinary(t, answer) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-adapter-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const file = path.join(root, 'guardtrellis');
  fs.writeFileSync(file, `#!${process.execPath}
const args = process.argv.slice(2);
if (args[0] === 'version') {
  process.stdout.write(JSON.stringify({ version: '0.2.1', protocols: [1] }) + '\\n');
} else {
  const chunks = [];
  process.stdin.on('data', c => chunks.push(c));
  process.stdin.on('end', () => {
    const request = JSON.parse(Buffer.concat(chunks).toString());
    const answer = (${answer.toString()})(request);
    process.stdout.write(answer.line);
    process.exitCode = answer.exit;
  });
}
`, { mode: 0o755 });
  return file;
}

function adapter(binary, request) {
  return spawnSync(process.execPath, [ADAPTER, binary, 'check', '--protocol', '1'], {
    input: JSON.stringify(request), encoding: 'utf8', timeout: 30_000,
  });
}

const request = {
  text: '😀 fictional', stage: 'input', profile: 'secrets',
  formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [],
};

test('a well-formed answer passes through unchanged', posixOnly, t => {
  const binary = fakeBinary(t, req => ({
    exit: 0,
    line: JSON.stringify({ version: 1, sdkVersion: '0.2.1', action: 'block', findings: [{ code: 'fictional_code', start: 3, end: 12 }] }) + '\n',
  }));
  const result = adapter(binary, request);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout).findings, [{ code: 'fictional_code', start: 3, end: 12 }]);
});

test('code point offsets instead of UTF-16 ones are refused', posixOnly, t => {
  // "😀 fictional" is 11 code points but 12 UTF-16 units: a code point span ends mid-text and
  // one past it would split nothing, so plant a span that ends past the UTF-16 length.
  const binary = fakeBinary(t, req => ({
    exit: 0,
    line: JSON.stringify({ version: 1, sdkVersion: '0.2.1', action: 'block', findings: [{ code: 'fictional_code', start: 1, end: 13 }] }) + '\n',
  }));
  const result = adapter(binary, request);
  assert.equal(result.status, 70);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /refused the exchange \(invalid-response\)/);
});

test('an accepted action without text, or two lines, is refused', posixOnly, t => {
  for (const line of [
    JSON.stringify({ version: 1, sdkVersion: '0.2.1', action: 'allow', findings: [] }) + '\n',
    JSON.stringify({ version: 1, sdkVersion: '0.2.1', action: 'block', findings: [] }) + '\n\n',
  ]) {
    const binary = fakeBinary(t, new Function('req', `return { exit: 0, line: ${JSON.stringify(line)} };`));
    assert.equal(adapter(binary, request).status, 70);
  }
});
