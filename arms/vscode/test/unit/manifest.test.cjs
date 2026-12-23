// The extension manifest and the arm's tree.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { ARM } = require('./helpers/load.cjs');

const manifest = JSON.parse(fs.readFileSync(path.join(ARM, 'package.json'), 'utf8'));
const lock = JSON.parse(fs.readFileSync(path.join(ARM, 'package-lock.json'), 'utf8'));
const REPO = path.resolve(ARM, '..', '..');
const PLACEHOLDER = 'guardtrellis-publisher-placeholder';

function walk(directory, found = []) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (['node_modules', 'out', '.git', 'dist', '.vscode-test', 'bin'].includes(entry.name)) {
      continue;
    }
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      walk(full, found);
    } else {
      found.push(full);
    }
  }
  return found;
}

test('the extension version is the repository VERSION', () => {
  const version = fs.readFileSync(path.join(REPO, 'VERSION'), 'utf8').trim();
  assert.equal(manifest.version, version);
  assert.equal(lock.version, version);
  assert.equal(lock.packages[''].version, version);
});

test('the publisher is one clearly marked placeholder, until the organisation publisher exists', () => {
  assert.equal(manifest.publisher, PLACEHOLDER);
  const mentions = walk(ARM).filter(file => fs.readFileSync(file).includes(PLACEHOLDER));
  assert.deepEqual(mentions.map(file => path.relative(ARM, file).replaceAll('\\', '/')).sort(),
    ['README.md', 'package.json', 'test/unit/manifest.test.cjs'], 'used in package.json, named in the release checklist');
});

test('the support routes agree with the release instructions', () => {
  const project = 'https://github.com/guardtrellis/guardtrellis';
  assert.equal(manifest.homepage, project);
  assert.equal(manifest.bugs.url, project + '/issues');
  for (const name of ['README.md', 'SUPPORT.md']) {
    const doc = fs.readFileSync(path.join(ARM, name), 'utf8');
    assert.ok(doc.includes('](' + manifest.bugs.url + ')'), name);
    assert.ok(doc.includes('](' + project + '/security/advisories/new)'), name);
  }
});

test('no Python anywhere in the arm', () => {
  const python = walk(ARM).filter(file => /\.pyw?$/.test(file) || /^#![^\n]*python/.test(fs.readFileSync(file, 'latin1').slice(0, 200)));
  assert.deepEqual(python, []);
});

test('desktop only, trusted workspaces only, active after start-up for automatic checks', () => {
  assert.deepEqual(manifest.extensionKind, ['ui']);
  assert.equal(manifest.capabilities.untrustedWorkspaces.supported, false);
  assert.equal(manifest.capabilities.virtualWorkspaces.supported, false);
  assert.deepEqual(manifest.activationEvents, ['onStartupFinished']);
  assert.equal(manifest.main, './out/extension.js');
  assert.equal(manifest.browser, undefined);
});

test('settings that choose the binary or the checks are User Settings only', () => {
  const properties = manifest.contributes.configuration.properties;
  for (const [name, property] of Object.entries(properties)) {
    assert.equal(property.scope, 'machine', name);
  }
  assert.equal(properties['guardtrellis.autoCheck.policy'].default, 'secrets');
  assert.deepEqual(properties['guardtrellis.autoCheck.policy'].enum, ['secrets', 'privacy']);
  assert.equal(properties['guardtrellis.autoCheck.maxFileSize'].default, 400_000);
  assert.equal(properties['guardtrellis.autoCheck.enabled'].default, true);
  assert.equal(properties['guardtrellis.pythonPath'], undefined);
  assert.deepEqual(properties['guardtrellis.hooks.policy'].enum, ['agent-default', 'secrets', 'privacy', 'audit']);
  assert.equal(properties['guardtrellis.hooks.policy'].default, 'agent-default');
});

test('the package ships compiled code, documents, notices and the binary digest, and no runtime dependencies', () => {
  assert.deepEqual(manifest.files, [
    'out/*.js', 'assets/icon.png', 'README.md', 'CHANGELOG.md', 'LICENSE.txt', 'NOTICE', 'PRIVACY.md', 'SUPPORT.md',
    'ThirdPartyNotices.txt', 'guardtrellis-binary.json',
  ]);
  assert.equal(manifest.dependencies, undefined);
  assert.equal(manifest.scripts['vscode:prepublish'], undefined, 'the VSIX builder packages a prebuilt out/');
});
