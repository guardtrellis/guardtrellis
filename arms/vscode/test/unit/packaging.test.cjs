// What the platform VSIX ships: a staged copy without development fields, the binary's
// digest, and third-party notices generated from the binary build's SBOM.
'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { ARM } = require('./helpers/load.cjs');
const stage = require('../../scripts/stage.cjs');
const notices = require('../../scripts/third-party-notices.cjs');
const inventory = require('../../scripts/check-inventory.cjs');

function scratch(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-packaging-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function distribution(sitePackages, name, version, licences) {
  const folder = path.join(sitePackages, `${name}-${version}.dist-info`);
  fs.mkdirSync(folder, { recursive: true });
  fs.writeFileSync(path.join(folder, 'METADATA'), `Name: ${name}\n`);
  for (const [relative, text] of Object.entries(licences)) {
    fs.mkdirSync(path.dirname(path.join(folder, relative)), { recursive: true });
    fs.writeFileSync(path.join(folder, relative), text);
  }
}

function sbom(root, components) {
  const file = path.join(root, 'binary.cdx.json');
  fs.writeFileSync(file, JSON.stringify({ bomFormat: 'CycloneDX', components }));
  return file;
}

const pypi = (name, version) => ({ name, version, purl: `pkg:pypi/${name}@${version}` });

test('notices hold every bundled component\'s licence text, CPython\'s included', t => {
  const root = scratch(t);
  const site = path.join(root, 'site-packages');
  distribution(site, 'jsonschema', '4.26.0', { 'licenses/COPYING': 'Fictional MIT text for jsonschema' });
  distribution(site, 'typing_extensions', '4.16.0', { 'licenses/LICENSE': 'Fictional PSF text for typing-extensions' });
  distribution(site, 'pyinstaller', '6.22.3', { 'COPYING.txt': 'Fictional GPL with the bootloader exception' });
  const python = path.join(root, 'LICENSE.txt');
  fs.writeFileSync(python, 'Fictional PSF licence for CPython');
  const text = notices.notices({
    sbom: sbom(root, [pypi('typing-extensions', '4.16.0'), pypi('jsonschema', '4.26.0'), pypi('pyinstaller', '6.22.3'),
      { name: 'cpython', version: '3.12.8', purl: 'pkg:generic/cpython@3.12.8' }]),
    'site-packages': site, 'python-license': python,
  });
  for (const expected of ['jsonschema 4.26.0', 'Fictional MIT text for jsonschema', 'Fictional PSF text for typing-extensions',
    'Fictional GPL with the bootloader exception', 'cpython 3.12.8', 'Fictional PSF licence for CPython']) {
    assert.ok(text.includes(expected), expected);
  }
  assert.ok(text.indexOf('cpython') < text.indexOf('jsonschema 4.26.0'), 'sorted by name');
});

test('a component without a licence, at another version, or of an unknown kind fails', t => {
  const root = scratch(t);
  const site = path.join(root, 'site-packages');
  distribution(site, 'attrs', '26.1.0', {});
  distribution(site, 'referencing', '0.36.0', { 'licenses/COPYING': 'x' });
  const python = path.join(root, 'LICENSE.txt');
  fs.writeFileSync(python, 'x');
  const run = components => notices.notices({ sbom: sbom(root, components), 'site-packages': site, 'python-license': python });
  assert.throws(() => run([pypi('attrs', '26.1.0')]), /attrs 26.1.0 has no licence file/);
  assert.throws(() => run([pypi('referencing', '0.37.0')]), /referencing 0.37.0 is not installed/);
  assert.throws(() => run([{ name: 'mystery', version: '1', purl: 'pkg:npm/mystery@1' }]), /no licence source/);
  assert.throws(() => run([]), /no components/);
});

test('staging copies what ships, strips development fields and records the binary digest', t => {
  const root = scratch(t);
  const out = path.join(root, 'stage');
  const noticesFile = path.join(root, 'notices.txt');
  fs.writeFileSync(noticesFile, 'Fictional notices '.repeat(10));
  const digest = 'c'.repeat(64);
  stage.stage({ out, 'binary-sha256': digest, 'binary-version': '0.2.1', notices: noticesFile });
  const manifest = JSON.parse(fs.readFileSync(path.join(out, 'package.json'), 'utf8'));
  assert.deepEqual(inventory.developmentFields(manifest), []);
  assert.equal(manifest.version, JSON.parse(fs.readFileSync(path.join(ARM, 'package.json'), 'utf8')).version);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'guardtrellis-binary.json'), 'utf8')), { sha256: digest, version: '0.2.1' });
  assert.ok(fs.existsSync(path.join(out, 'ThirdPartyNotices.txt')));
  assert.ok(fs.existsSync(path.join(out, 'out', 'extension.js')));
  for (const absent of ['src', 'test', 'scripts', 'node_modules', 'tsconfig.json']) {
    assert.equal(fs.existsSync(path.join(out, absent)), false, absent);
  }
  assert.throws(() => stage.stage({ out, 'binary-sha256': digest, 'binary-version': '0.2.1', notices: noticesFile }), /EEXIST/);
  assert.throws(() => stage.parse(['--out', out]), /usage/);
  assert.throws(() => stage.parse(['--out', out, '--binary-sha256', 'X', '--binary-version', '1', '--notices', noticesFile]), /64 lowercase hex/);
});

function vsixEntries(binary, digest, extra = {}) {
  const entries = new Map();
  for (const file of inventory.expectedFiles(ARM, true)) {
    const name = { 'README.md': 'readme.md', 'CHANGELOG.md': 'changelog.md' }[file] ?? file;
    entries.set(`extension/${name}`, Buffer.from(file === 'package.json' ? '{"name":"x"}' : 'Fictional content '.repeat(10)));
  }
  entries.set('extension/guardtrellis-binary.json', Buffer.from(JSON.stringify({ sha256: digest, version: '0.2.1' })));
  entries.set('extension/bin/guardtrellis/guardtrellis', binary);
  entries.set('extension.vsixmanifest', Buffer.from('<x/>'));
  for (const [name, value] of Object.entries(extra)) {
    entries.set(name, Buffer.from(value));
  }
  return entries;
}

test('a built VSIX must carry the notices, the binary its digest names, and no development fields', () => {
  const binary = Buffer.from('fictional binary');
  const digest = createHash('sha256').update(binary).digest('hex');
  assert.deepEqual(inventory.checkVsix(vsixEntries(binary, digest)), []);
  assert.deepEqual(inventory.checkVsix(vsixEntries(binary, 'd'.repeat(64))), ['guardtrellis-binary.json does not match the bundled binary']);
  assert.deepEqual(inventory.checkVsix(vsixEntries(binary, digest, { 'extension/package.json': '{"scripts":{}}' })),
    ['package.json carries scripts']);
  assert.deepEqual(inventory.checkVsix(vsixEntries(binary, digest, { 'extension/src/extension.ts': 'x' })),
    ['unexpected src/extension.ts']);
  const withoutNotices = vsixEntries(binary, digest);
  withoutNotices.delete('extension/ThirdPartyNotices.txt');
  assert.deepEqual(inventory.checkVsix(withoutNotices), ['missing ThirdPartyNotices.txt']);
});
