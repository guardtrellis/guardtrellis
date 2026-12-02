// The client against a real guardtrellis binary. Runs when GUARDTRELLIS_TEST_BINARY names one
// (CI sets it on every OS); finding codes come from the binary's answers, never from here.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { githubToken, privateKey } = require('../fixtures/secrets.cjs');
const { GuardTrellisClient } = require('../../out/client.js');
const copilot = require('../../out/copilot.js');

const BINARY = process.env.GUARDTRELLIS_TEST_BINARY || '';
const skip = path.isAbsolute(BINARY) ? false : 'Set GUARDTRELLIS_TEST_BINARY to a guardtrellis binary';

function client() {
  return new GuardTrellisClient(async () => ({ path: BINARY, source: 'configured' }));
}

function request(text, settings = {}) {
  return {
    text, stage: 'input', profile: 'secrets',
    formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [], ...settings,
  };
}

const signal = () => new AbortController().signal;

test('the binary speaks protocol 1 and allows clean text unchanged', { skip }, async () => {
  const gt = client();
  const info = await gt.binary(signal());
  assert.match(info.version, /^\d+\.\d+\.\d+/);
  const text = '﻿Fictional draft\r\nこんにちは 😀\n';
  assert.deepEqual(await gt.check(request(text), signal()), { action: 'allow', findings: [], text, sdkVersion: info.version });
});

test('a credential is blocked at UTF-16 offsets, after astral characters', { skip }, async () => {
  const token = githubToken();
  const text = `😀😀 key ${token} end`;
  const result = await client().check(request(text), signal());
  assert.equal(result.action, 'block');
  assert.equal(result.text, undefined);
  const located = result.findings.filter(finding => text.slice(finding.start, finding.end) === token);
  assert.equal(located.length, 1, 'one finding covers exactly the token');
  const key = await client().check(request(`notes\n${privateKey()}\n`), signal());
  assert.equal(key.action, 'block');
});

test('privacy masks personal details; secrets alone leaves them', { skip }, async () => {
  const email = 'mira@example.org';
  const text = `😀 Email ${email} today`;
  const masked = await client().check(request(text, { profile: 'privacy' }), signal());
  assert.equal(masked.action, 'redact');
  assert.equal(masked.text.includes(email), false);
  assert.ok(masked.findings.some(finding => text.slice(finding.start, finding.end) === email));
  const secretsOnly = await client().check(request(text), signal());
  assert.equal(secretsOnly.action, 'allow');
});

test('Copilot setup: dry run, then install, writing only inside the project', { skip }, async t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-copilot-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const project = path.join(root, 'project');
  const home = path.join(root, 'home');
  fs.mkdirSync(path.join(project, '.git'), { recursive: true });
  fs.mkdirSync(home);
  const saved = {};
  for (const [name, value] of Object.entries({
    HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'),
    XDG_STATE_HOME: path.join(home, '.state'), XDG_DATA_HOME: path.join(home, '.data'),
    XDG_CACHE_HOME: path.join(home, '.cache'), APPDATA: path.join(home, 'AppData', 'Roaming'),
    LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
  })) {
    saved[name] = process.env[name];
    process.env[name] = value;
  }
  t.after(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  });
  const gt = client();
  const run = (args, cwd, s) => gt.run(args, { cwd, signal: s, timeoutMs: copilot.INSTALL_TIMEOUT_MS, limits: copilot.INSTALL_LIMITS });
  const planned = await copilot.plan(run, project, signal());
  assert.equal(planned.kind, 'change', planned.message);
  assert.equal(fs.existsSync(path.join(project, '.github')), false, 'a dry run writes nothing');
  const applied = await copilot.apply(run, project, planned.preview, signal());
  assert.equal(applied.ok, true, applied.message);
  const config = JSON.parse(fs.readFileSync(path.join(project, '.github', 'hooks', 'guardtrellis.json'), 'utf8'));
  assert.equal(config.version, 1);
  assert.equal((await copilot.plan(run, project, signal())).kind, 'unchanged');
});
