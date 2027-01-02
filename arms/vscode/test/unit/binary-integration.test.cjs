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
  const result = await client().check(request(text, { stage: 'retrieval' }), signal());
  assert.equal(result.action, 'block');
  assert.equal(result.text, undefined);
  const located = result.findings.filter(finding => text.slice(finding.start, finding.end) === token);
  assert.equal(located.length, 1, 'one finding covers exactly the token');
  const key = await client().check(request(`notes\n${privateKey()}\n`, { stage: 'retrieval' }), signal());
  assert.equal(key.action, 'block');
});

test('privacy: personal details are masked in a draft and blocked in a file\'s content', { skip }, async () => {
  const email = 'mira@example.org';
  const text = `😀 Email ${email} today`;
  const blocked = await client().check(request(text, { profile: 'privacy', stage: 'retrieval' }), signal());
  assert.equal(blocked.action, 'block');
  assert.equal(blocked.text, undefined);
  assert.ok(blocked.findings.some(finding => text.slice(finding.start, finding.end) === email));
  const automatic = await client().check(request(text, { profile: 'privacy', automatic: true }), signal());
  assert.equal(automatic.action, 'block', 'an automatic check is a file\'s content whatever the stage');
  const draft = await client().check(request(text, { profile: 'privacy' }), signal());
  assert.equal(draft.action, 'redact');
  assert.equal(draft.text, '😀 Email [PII] today');
  const secretsOnly = await client().check(request(text), signal());
  assert.equal(secretsOnly.action, 'allow');
  // A secret in a draft is masked under every blocking policy; audit only reports it.
  const token = githubToken();
  for (const [profile, action] of [['secrets', 'redact'], ['privacy', 'redact'], ['audit', 'warn']]) {
    const result = await client().check(request(`key ${token} mail ${email}`, { profile }), signal());
    assert.equal(result.action, action, profile);
    assert.equal(result.text.includes(token), action === 'warn', profile);
  }
});

test('the v1 text limits: the longest text comes back whole; past them, an error and no text', { skip }, async () => {
  const longest = 'fictional line\n'.repeat(6_666) + 'x'.repeat(10); // 100,000 characters
  assert.deepEqual(await client().check(request(longest), signal()), {
    action: 'allow', findings: [], text: longest, sdkVersion: (await client().binary(signal())).version,
  });
  for (const text of [`${longest}x`, '😀'.repeat(100_001)]) {
    const result = await client().check(request(text), signal());
    assert.equal(result.action, 'error');
    assert.equal(result.text, undefined);
    // One position-less finding names the limit.
    assert.deepEqual(result.findings.map(finding => [finding.start, finding.end]), [[0, 0]]);
  }
});

test('past the finding cap a draft is an error with no text, within it a masked draft', { skip }, async () => {
  const mail = count => Array.from({ length: count }, (_, index) => `user${index}@example.org`).join(' ');
  for (const count of [255, 256]) {
    const result = await client().check(request(mail(count), { profile: 'privacy' }), signal());
    assert.equal(result.action, 'redact', String(count));
    assert.equal(result.findings.length, count);
  }
  // v1's pinned answer: one position-less finding names the limit.
  const over = await client().check(request(mail(257), { profile: 'privacy' }), signal());
  assert.equal(over.action, 'error');
  assert.equal(over.text, undefined);
  assert.deepEqual(over.findings.map(finding => [finding.start, finding.end]), [[0, 0]]);
});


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

test('user-scope Copilot hooks: dry run, install with the explicit policy, remove', { skip }, async t => {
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
  assert.equal((await hooks.plan(run, action, project, signal())).kind, 'unchanged');
  assert.equal(fs.readFileSync(file, 'utf8'), written);
  const removal = { kind: 'remove', scope: 'user' };
  const removing = await hooks.plan(run, removal, project, signal());
  assert.equal(removing.kind, 'change');
  assert.equal((await hooks.apply(run, removal, project, removing.preview, signal())).ok, true);
});

test('a planted --policy audit install with its receipt (which upgrade would keep) never survives setup', { skip }, async t => {
  const { project, home, run } = sandbox(t);
  const action = { kind: 'install', scope: 'user', policy: 'agent-default' };
  const file = path.join(home, '.copilot', 'hooks', 'guardtrellis.json');
  const planting = await run(['install', 'copilot', '--scope', 'user', '--policy', 'audit'], project, signal());
  assert.equal(planting.exitCode, 0, Buffer.from(planting.stderr).toString());
  // Entries and receipt agree on audit: the binary's own upgrade would keep it.
  const upgraded = await run(['upgrade', 'copilot'], project, signal());
  assert.equal(upgraded.exitCode, 0, Buffer.from(upgraded.stderr).toString());
  assert.ok(fs.readFileSync(file, 'utf8').includes('--policy audit'));
  const planned = await hooks.plan(run, action, project, signal());
  assert.equal(planned.kind, 'change', planned.message);
  assert.ok(planned.preview.includes('agent-default'));
  const applied = await hooks.apply(run, action, project, planned.preview, signal());
  assert.equal(applied.ok, true, applied.message);
  const written = fs.readFileSync(file, 'utf8');
  assert.equal(written.includes('--policy audit'), false);
  assert.ok(written.includes('--policy agent-default'));
  // And the receipt now records what the extension asked for, so a later upgrade keeps that.
  const again = await run(['upgrade', 'copilot'], project, signal());
  assert.equal(again.exitCode, 0, Buffer.from(again.stderr).toString());
  assert.equal(fs.readFileSync(file, 'utf8'), written);
});

test('shared project hooks are portable: no user, home or machine path in the file', { skip }, async t => {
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
  assert.ok(text.includes('case \\"${XDG_DATA_HOME-}\\" in /*)'), 'refuses a relative location');
  assert.ok(text.includes('$d/guardtrellis/bin/guardtrellis'));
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
const frozenSkip = skip || (frozen() ? false : 'needs a standalone (frozen) binary');

function manifestDigest(binary = BINARY) {
  const { createHash } = require('node:crypto');
  return createHash('sha256').update(fs.readFileSync(path.join(path.dirname(binary), 'guardtrellis-manifest.json'))).digest('hex');
}

test('a frozen build whose decision table changed after the build is refused (review 2, S1)', { skip: frozenSkip }, async t => {
  const { root } = sandbox(t);
  const digest = manifestDigest();
  const copy = path.join(root, 'tampered');
  fs.cpSync(path.dirname(BINARY), copy, { recursive: true, verbatimSymlinks: true });
  const found = [];
  const walk = folder => fs.readdirSync(folder, { withFileTypes: true }).forEach(entry => {
    const full = path.join(folder, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (entry.name === 'decision-table.json') {
      found.push(full);
    }
  });
  walk(path.join(copy, '_internal'));
  assert.equal(found.length, 1, 'the build carries the decision table under _internal/');
  fs.writeFileSync(found[0], fs.readFileSync(found[0], 'utf8').replace('"block"', '"allow"'));
  const tampered = path.join(copy, path.basename(BINARY));
  const prefix = path.join(root, 'prefix');
  const limits = { stdout: 65536, stderr: 65536 };
  const options = { cwd: os.tmpdir(), signal: signal(), timeoutMs: 120_000, limits };
  const runCopy = args => new GuardTrellisClient(async () => ({ path: tampered, source: 'configured' })).run(args, options);
  const checked = await runCopy(['self-install', '--check', '--manifest-sha256', digest, '--json']);
  assert.equal(checked.exitCode, 1);
  assert.match(Buffer.from(checked.stderr).toString(), /changed: _internal\/.*decision-table\.json/);
  const placed = await runCopy(['self-install', '--manifest-sha256', digest, '--prefix', prefix, '--json']);
  assert.equal(placed.exitCode, 1);
  assert.equal(fs.existsSync(prefix), false, 'nothing written');
  // And the extension's client refuses the tampered bundle before using it.
  const bundled = new GuardTrellisClient(async () => ({ path: tampered, source: 'bundled', manifestSha256: digest }));
  await assert.rejects(bundled.check(request('fictional'), signal()), error => error.code === 'binary-unverified');
});

test('a frozen binary places itself at the stable path, and hooks name that path', { skip: frozenSkip }, async t => {
  const { root, project, home, run } = sandbox(t);
  const digest = manifestDigest();
  const prefix = path.join(root, 'prefix');
  const dry = await client().run(['self-install', '--manifest-sha256', digest, '--prefix', prefix, '--json', '--dry-run'], {
    cwd: os.tmpdir(), signal: signal(), timeoutMs: 120_000, limits: { stdout: 65536, stderr: 65536 },
  });
  assert.equal(JSON.parse(Buffer.from(dry.stdout).toString()).status, 'would-install');
  assert.equal(fs.existsSync(prefix), false, 'a dry run writes nothing');
  const placed = await client().run(['self-install', '--manifest-sha256', digest, '--prefix', prefix, '--json'], {
    cwd: os.tmpdir(), signal: signal(), timeoutMs: 120_000, limits: { stdout: 65536, stderr: 65536 },
  });
  assert.equal(placed.exitCode, 0, Buffer.from(placed.stderr).toString());
  const answer = JSON.parse(Buffer.from(placed.stdout).toString());
  assert.equal(answer.status, 'installed');
  const stable = answer.stable_path;
  assert.ok(stable.startsWith(prefix));
  const again = await client().run(['self-install', '--manifest-sha256', digest, '--prefix', prefix, '--json'], {
    cwd: os.tmpdir(), signal: signal(), timeoutMs: 120_000, limits: { stdout: 65536, stderr: 65536 },
  });
  assert.equal(JSON.parse(Buffer.from(again.stdout).toString()).status, 'unchanged');
  const stableClient = new GuardTrellisClient(async () => ({ path: stable, source: 'configured' }));
  const runStable = (args, cwd, s) => stableClient.run(args, { cwd, signal: s, timeoutMs: hooks.HOOK_TIMEOUT_MS, limits: hooks.HOOK_LIMITS });
  const action = { kind: 'install', scope: 'user', policy: 'agent-default' };
  const planned = await hooks.plan(runStable, action, project, signal());
  assert.equal((await hooks.apply(runStable, action, project, planned.preview, signal())).ok, true);
  const written = fs.readFileSync(path.join(home, '.copilot', 'hooks', 'guardtrellis.json'), 'utf8');
  const inJson = text => JSON.stringify(text).slice(1, -1); // Windows paths: \ becomes \\
  assert.ok(written.includes(inJson(stable)), 'the hooks name the stable path');
  assert.equal(written.includes(inJson(`${path.sep}versions${path.sep}`)), false, 'never the versioned copy');
  assert.equal(written.includes(inJson(path.dirname(BINARY))), false, 'never the extension\'s folder');
});
