// Activation and checks work offline: with every network module and fetch blocked, the
// extension activates, checks a document and reports it, and never asks for the network.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { OUT, binaryAnswers, fakeSpawn, load } = require('./helpers/load.cjs');
const { createDocument, Uri } = require('./helpers/vscode-mock.cjs');

const NETWORK = ['http', 'https', 'http2', 'net', 'tls', 'dns', 'dgram', 'undici', 'ws'];

function isNetwork(request) {
  return NETWORK.includes(request.replace(/^node:/, '').split('/')[0]);
}

function blockNetwork(t) {
  const asked = [];
  const original = Module._load;
  Module._load = function blocked(request, parent, isMain) {
    if (isNetwork(request)) {
      asked.push(request);
      throw new Error(`network module ${request} is blocked in this test`);
    }
    return original.call(this, request, parent, isMain);
  };
  const saved = { fetch: globalThis.fetch, WebSocket: globalThis.WebSocket };
  const refuse = name => () => {
    asked.push(name);
    throw new Error(`${name} is blocked in this test`);
  };
  globalThis.fetch = refuse('fetch');
  globalThis.WebSocket = refuse('WebSocket');
  t.after(() => {
    Module._load = original;
    globalThis.fetch = saved.fetch;
    globalThis.WebSocket = saved.WebSocket;
  });
  return asked;
}

test('activation, self-install, doctor and an automatic check succeed with the network blocked', async t => {
  const asked = blockNetwork(t);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-offline-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const binary = path.join(root, 'bin', 'guardtrellis', process.platform === 'win32' ? 'guardtrellis.exe' : 'guardtrellis');
  const { spawn } = fakeSpawn(t, binaryAnswers(request => ({
    action: 'block', findings: [{ code: 'fictional_code', start: 0, end: request.text.length }],
  }), undefined, (_command, args, child) => {
    if (args[0] !== 'self-install') {
      return false;
    }
    child.finish(0, { status: 'unchanged', stable_path: binary, version: '0.2.1', previous_version: '0.2.1' });
    return true;
  }));
  const { module: extension, mock } = load(t, 'extension');
  fs.mkdirSync(path.dirname(binary), { recursive: true });
  fs.writeFileSync(binary, 'fictional\n', { mode: 0o755 });
  const sha256 = require('node:crypto').createHash('sha256').update('fictional\n').digest('hex');
  fs.writeFileSync(path.join(root, 'guardtrellis-binary.json'), JSON.stringify({ sha256, version: '0.2.1' }));
  const document = createDocument({ uri: Uri.file('/work/offline.txt'), text: 'fictional text' });
  mock.api.workspace.textDocuments = [document];
  const context = mock.context(root);
  const api = extension.activate(context);
  t.after(() => context.subscriptions.forEach(item => item.dispose()));
  assert.ok(mock.state.commands.size > 0);
  await api.ready;
  const ran = spawn.mock.calls.map(call => call.arguments[1][0]);
  assert.ok(ran.includes('self-install') && ran.includes('doctor'), ran.join(' '));
  await new Promise(resolve => setTimeout(resolve, 600));
  for (let index = 0; index < 5; index++) {
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.equal(mock.state.diagnostics.get(document.uri.toString())?.length, 1);
  await mock.api.commands.executeCommand('guardtrellis.checkSetup');
  assert.deepEqual(asked, [], 'no network module or API was asked for');
});

test('the blocker itself works: a planted network require is caught', t => {
  const asked = blockNetwork(t);
  assert.throws(() => require('node:https'), /blocked/);
  assert.throws(() => globalThis.fetch('https://example.invalid'), /blocked/);
  assert.deepEqual(asked, ['node:https', 'fetch']);
});

test('the compiled extension imports no network module', () => {
  for (const name of fs.readdirSync(OUT).filter(file => file.endsWith('.js'))) {
    const source = fs.readFileSync(path.join(OUT, name), 'utf8');
    for (const match of source.matchAll(/require\("([^"]+)"\)/g)) {
      assert.equal(isNetwork(match[1]), false, `${name} requires ${match[1]}`);
    }
    assert.equal(/\bfetch\s*\(|\bWebSocket\b|XMLHttpRequest/.test(source), false, `${name} uses a network API`);
  }
});
