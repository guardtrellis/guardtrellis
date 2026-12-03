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
const hooks = require('../../out/hooks.js');
const { spawnSync } = require('node:child_process');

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

test('a document past the protocol limit gets the SDK\'s error answer, never a silent failure', { skip }, async () => {
  const text = 'fictional line\n'.repeat(10_000); // 150,000 characters
  const result = await client().check(request(text), signal());
  assert.equal(result.action, 'error');
  assert.equal(result.findings.length, 1);
  assert.deepEqual([result.findings[0].start, result.findings[0].end], [0, 0]);
});

// `install --policy` arrives with WS1.3's int-fix3; until the binary has it, the hooks tests
// that pass the extension's explicit policy cannot run against it.
function installTakesPolicy() {
  const proc = spawnSync(BINARY, ['install', '--help'], { encoding: 'utf8', env: { HOME: os.tmpdir() } });
  return proc.stdout.includes('--policy');
}
const hooksSkip = skip || (installTakesPolicy() ? false : 'this binary\'s install has no --policy yet (int-fix3)');

function sandbox(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-hooks-')));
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
  const run = (args, cwd, s) => gt.run(args, { cwd, signal: s, timeoutMs: hooks.HOOK_TIMEOUT_MS, limits: hooks.HOOK_LIMITS });
  return { root, project, home, run };
}

test('user-scope Copilot hooks: dry run, install with the explicit policy, remove', { skip: hooksSkip }, async t => {
  const { project, home, run } = sandbox(t);
  const action = { kind: 'install', scope: 'user', policy: 'agent-default' };
  const file = path.join(home, '.copilot', 'hooks', 'guardtrellis.json');
  // A weaker policy planted in an existing GuardTrellis file (here: one written with
  // --policy audit, its install receipt then removed) is not carried over.
  const planting = await run(['install', 'copilot', '--scope', 'user', '--policy', 'audit'], project, signal());
  assert.equal(planting.exitCode, 0, Buffer.from(planting.stderr).toString());
  fs.rmSync(path.join(home, '.state', 'guardtrellis', 'installs'), { recursive: true, force: true });
  assert.ok(fs.readFileSync(file, 'utf8').includes('--policy audit'));
  const planned = await hooks.plan(run, action, project, signal());
  assert.equal(planned.kind, 'change', planned.message);
  assert.equal(planned.target.path, file);
  const applied = await hooks.apply(run, action, project, planned.preview, signal());
  assert.equal(applied.ok, true, applied.message);
  const written = fs.readFileSync(file, 'utf8');
  assert.equal(written.includes('--policy audit'), false);
  assert.ok(written.includes('--policy agent-default'));
  const removal = { kind: 'remove', scope: 'user' };
  const removing = await hooks.plan(run, removal, project, signal());
  assert.equal(removing.kind, 'change');
  assert.equal((await hooks.apply(run, removal, project, removing.preview, signal())).ok, true);
});

test('shared project hooks are portable: no user, home or machine path in the file', { skip: hooksSkip }, async t => {
  const { project, home, run } = sandbox(t);
  const action = { kind: 'install', scope: 'project', policy: 'agent-default' };
  const planned = await hooks.plan(run, action, project, signal());
  assert.equal(planned.kind, 'change', planned.message);
  assert.ok(hooks.insideFolder(planned.target, project));
  assert.equal(fs.existsSync(path.join(project, '.github')), false, 'a dry run writes nothing');
  assert.equal((await hooks.apply(run, action, project, planned.preview, signal())).ok, true);
  const text = fs.readFileSync(path.join(project, '.github', 'hooks', 'guardtrellis.json'), 'utf8');
  for (const leaked of [BINARY, home, project]) {
    assert.equal(text.includes(leaked), false);
  }
  assert.ok(text.includes('${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis'));
  assert.equal((await hooks.plan(run, action, project, signal())).kind, 'unchanged');
});

// The B1 path end to end, with a standalone (frozen) binary as CI builds it: self-install
// into a temporary prefix, then hooks written by the stable binary name the stable path,
// never the versioned copy or the extension's folder.
function frozen() {
  if (!path.isAbsolute(BINARY)) {
    return false;
  }
  const proc = spawnSync(BINARY, ['version', '--json'], { encoding: 'utf8', env: { HOME: os.tmpdir() } });
  try {
    return JSON.parse(proc.stdout).build.frozen === true;
  } catch {
    return false;
  }
}
const frozenSkip = skip || (frozen() ? hooksSkip : 'needs a standalone (frozen) binary');

test('a frozen binary places itself at the stable path, and hooks name that path', { skip: frozenSkip }, async t => {
  const { root, project, home, run } = sandbox(t);
  const { createHash } = require('node:crypto');
  const digest = createHash('sha256').update(fs.readFileSync(BINARY)).digest('hex');
  const prefix = path.join(root, 'prefix');
  const placed = await client().run(['self-install', '--sha256', digest, '--prefix', prefix, '--json'], {
    cwd: os.tmpdir(), signal: signal(), timeoutMs: 120_000, limits: { stdout: 65536, stderr: 65536 },
  });
  assert.equal(placed.exitCode, 0, Buffer.from(placed.stderr).toString());
  const answer = JSON.parse(Buffer.from(placed.stdout).toString());
  assert.equal(answer.status, 'installed');
  const stable = answer.stable_path;
  assert.ok(stable.startsWith(prefix));
  const again = await client().run(['self-install', '--sha256', digest, '--prefix', prefix, '--json'], {
    cwd: os.tmpdir(), signal: signal(), timeoutMs: 120_000, limits: { stdout: 65536, stderr: 65536 },
  });
  assert.equal(JSON.parse(Buffer.from(again.stdout).toString()).status, 'unchanged');
  const stableClient = new GuardTrellisClient(async () => ({ path: stable, source: 'configured' }));
  const runStable = (args, cwd, s) => stableClient.run(args, { cwd, signal: s, timeoutMs: hooks.HOOK_TIMEOUT_MS, limits: hooks.HOOK_LIMITS });
  const action = { kind: 'install', scope: 'user', policy: 'agent-default' };
  const planned = await hooks.plan(runStable, action, project, signal());
  assert.equal((await hooks.apply(runStable, action, project, planned.preview, signal())).ok, true);
  const written = fs.readFileSync(path.join(home, '.copilot', 'hooks', 'guardtrellis.json'), 'utf8');
  assert.ok(written.includes(stable), 'the hooks name the stable path');
  assert.equal(written.includes(`${path.sep}versions${path.sep}`), false, 'never the versioned copy');
  assert.equal(written.includes(path.dirname(BINARY)), false, 'never the extension\'s folder');
});
