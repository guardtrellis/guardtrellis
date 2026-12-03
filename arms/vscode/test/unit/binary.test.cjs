// Finding the binary: the bundled one first, then an absolute path from User Settings, else a
// clear error. Never PATH, never the workspace, never a relative path.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { fakeSpawn } = require('./helpers/load.cjs');
const binary = require('../../out/binary.js');
const { CheckError } = require('../../out/process.js');

const posixOnly = { skip: process.platform === 'win32' ? 'executable bits and links are POSIX' : false };
const name = process.platform === 'win32' ? 'guardtrellis.exe' : 'guardtrellis';

function scratch(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-binary-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function executable(file, mode = 0o755) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'fictional binary\n', { mode });
  return file;
}

function code(expected) {
  return error => error instanceof CheckError && error.code === expected;
}

const DIGEST = 'b'.repeat(64);

function manifest(extension, digest = DIGEST) {
  fs.writeFileSync(path.join(extension, 'guardtrellis-binary.json'), JSON.stringify({ manifest_sha256: digest, version: '0.2.1' }));
}

function setup(t) {
  const root = scratch(t);
  const extension = path.join(root, 'extension');
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(extension);
  fs.mkdirSync(workspace);
  return { root, extension, workspace };
}

test('the bundled binary comes first, at <extension>/bin/guardtrellis/', async t => {
  const { root, extension, workspace } = setup(t);
  const bundled = executable(path.join(extension, 'bin', 'guardtrellis', name));
  manifest(extension);
  const configured = executable(path.join(root, 'elsewhere', name));
  assert.equal(binary.bundledBinaryPath(extension), bundled);
  assert.deepEqual(
    await binary.resolveBinary({ extensionPath: extension, configuredPath: configured, workspaceFolders: [workspace] }),
    { path: bundled, source: 'bundled', manifestSha256: DIGEST },
  );
});

test('a bundled binary without the manifest digest it was built with is not used', async t => {
  const { root, extension, workspace } = setup(t);
  executable(path.join(extension, 'bin', 'guardtrellis', name));
  const configured = executable(path.join(root, 'elsewhere', name));
  for (const content of [undefined, '{}', '{"manifest_sha256":"short"}', 'not json',
    JSON.stringify({ manifest_sha256: 'B'.repeat(64) }), JSON.stringify({ sha256: 'b'.repeat(64) })]) {
    const file = path.join(extension, 'guardtrellis-binary.json');
    fs.rmSync(file, { force: true });
    if (content !== undefined) {
      fs.writeFileSync(file, content);
    }
    await assert.rejects(
      binary.resolveBinary({ extensionPath: extension, configuredPath: configured, workspaceFolders: [workspace] }),
      code('binary-unverified'),
    );
  }
});

test('the build manifest must have the recorded digest and list the executable as it is', async t => {
  const { extension } = setup(t);
  const { bundle } = require('./helpers/load.cjs');
  const { executable: exe, digest } = bundle(extension);
  await binary.verifyBuildManifest(exe, digest);
  await assert.rejects(binary.verifyBuildManifest(exe, 'c'.repeat(64)), code('binary-unverified'));
  fs.appendFileSync(exe, 'changed');
  await assert.rejects(binary.verifyBuildManifest(exe, digest), code('binary-unverified'));
  const other = bundle(path.join(extension, 'other'));
  fs.rmSync(path.join(path.dirname(other.executable), 'guardtrellis-manifest.json'));
  await assert.rejects(binary.verifyBuildManifest(other.executable, other.digest), code('binary-unverified'));
});

test('sha256File hashes a file', async t => {
  const { root } = setup(t);
  const file = path.join(root, 'data');
  fs.writeFileSync(file, 'abc');
  assert.equal(await binary.sha256File(file), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('without a bundled binary, the absolute path from User Settings is used', async t => {
  const { root, extension, workspace } = setup(t);
  const configured = executable(path.join(root, 'tools', name));
  assert.deepEqual(
    await binary.resolveBinary({ extensionPath: extension, configuredPath: configured, workspaceFolders: [workspace] }),
    { path: configured, source: 'configured' },
  );
});

test('with neither, the error says the binary is missing; PATH and the workspace are never searched', async t => {
  const { root, extension, workspace } = setup(t);
  const onPath = path.join(root, 'on-path');
  executable(path.join(onPath, name));
  executable(path.join(workspace, name));
  executable(path.join(workspace, 'bin', 'guardtrellis', name));
  const savedPath = process.env.PATH;
  process.env.PATH = `${onPath}${path.delimiter}${savedPath}`;
  t.after(() => { process.env.PATH = savedPath; });
  for (const configuredPath of [undefined, null, '']) {
    await assert.rejects(
      binary.resolveBinary({ extensionPath: extension, configuredPath, workspaceFolders: [workspace] }),
      code('binary-missing'),
    );
  }
});

test('relative, padded or non-string paths are refused', async t => {
  const { extension, workspace } = setup(t);
  for (const configuredPath of [name, `./${name}`, `bin/${name}`, ` /opt/${name}`, 42, ['x'], '/opt/a\0b']) {
    await assert.rejects(
      binary.resolveBinary({ extensionPath: extension, configuredPath, workspaceFolders: [workspace] }),
      code('invalid-binary-path'),
    );
  }
});

test('a workspace folder that holds the home folder (~ or /) does not refuse delivery\'s path', async t => {
  const { root, extension } = setup(t);
  const home = path.join(root, 'home');
  const stable = executable(path.join(home, '.local', 'share', 'guardtrellis', 'bin', name));
  for (const folder of [home, root]) {
    assert.deepEqual(
      await binary.resolveBinary({ extensionPath: extension, configuredPath: stable, workspaceFolders: [folder], home }),
      { path: stable, source: 'configured' },
    );
  }
  const repository = path.join(home, 'repository');
  const planted = executable(path.join(repository, 'tools', name));
  await assert.rejects(
    binary.resolveBinary({ extensionPath: extension, configuredPath: planted, workspaceFolders: [repository], home }),
    code('invalid-binary-path'),
  );
});

test('a configured binary inside an open workspace folder is refused', async t => {
  const { extension, workspace } = setup(t);
  const planted = executable(path.join(workspace, 'tools', name));
  await assert.rejects(
    binary.resolveBinary({ extensionPath: extension, configuredPath: planted, workspaceFolders: [workspace] }),
    code('invalid-binary-path'),
  );
});

test('a configured link that leads into the workspace is refused', posixOnly, async t => {
  const { root, extension, workspace } = setup(t);
  const planted = executable(path.join(workspace, name));
  const link = path.join(root, 'link-dir', name);
  fs.mkdirSync(path.dirname(link));
  fs.symlinkSync(planted, link);
  await assert.rejects(
    binary.resolveBinary({ extensionPath: extension, configuredPath: link, workspaceFolders: [workspace] }),
    code('invalid-binary-path'),
  );
});

test('missing, non-executable or non-file binaries are unavailable', posixOnly, async t => {
  const { root, extension, workspace } = setup(t);
  const plain = executable(path.join(root, 'plain', name), 0o644);
  const folder = path.join(root, 'folder', name);
  fs.mkdirSync(folder, { recursive: true });
  for (const configuredPath of [plain, folder, path.join(root, 'absent', name)]) {
    await assert.rejects(
      binary.resolveBinary({ extensionPath: extension, configuredPath, workspaceFolders: [workspace] }),
      code('binary-unavailable'),
    );
  }
});

test('a bundled binary that is a link or not executable is refused, not skipped', posixOnly, async t => {
  const { root, extension, workspace } = setup(t);
  const configured = executable(path.join(root, 'tools', name));
  const bundled = path.join(extension, 'bin', 'guardtrellis', name);
  executable(bundled, 0o644);
  await assert.rejects(
    binary.resolveBinary({ extensionPath: extension, configuredPath: configured, workspaceFolders: [workspace] }),
    code('binary-unavailable'),
  );
  fs.rmSync(bundled);
  fs.symlinkSync(configured, bundled);
  await assert.rejects(
    binary.resolveBinary({ extensionPath: extension, configuredPath: configured, workspaceFolders: [workspace] }),
    code('binary-unavailable'),
  );
});

test('Windows paths: drive-letter absolute only, the .exe name, case-insensitive containment', () => {
  assert.equal(binary.acceptablePath('C:\\Tools\\guardtrellis.exe', 'win32'), true);
  assert.equal(binary.acceptablePath('d:/tools/guardtrellis.EXE', 'win32'), true);
  for (const value of ['\\\\server\\share\\guardtrellis.exe', '\\\\?\\C:\\guardtrellis.exe', 'guardtrellis.exe', '/usr/bin/guardtrellis', 'C:guardtrellis.exe',
    'C:\\tools\\guardtrellis', 'C:\\tools\\guardtrellis.com', 'C:\\tools\\guardtrellis.exe.txt']) {
    assert.equal(binary.acceptablePath(value, 'win32'), false, value);
  }
  assert.equal(binary.bundledBinaryPath('C:\\ext', 'win32'), 'C:\\ext\\bin\\guardtrellis\\guardtrellis.exe');
  assert.equal(binary.bundledBinaryPath('/ext', 'linux'), '/ext/bin/guardtrellis/guardtrellis');
  assert.equal(binary.bundledBinaryPath('/ext', 'darwin'), '/ext/bin/guardtrellis/guardtrellis');
  assert.equal(binary.containsPath('C:\\Work\\Repo', 'c:\\work\\repo\\tools\\x.exe', 'win32'), true);
  assert.equal(binary.containsPath('C:\\Work\\Repo', 'C:\\Work\\Repo2\\x.exe', 'win32'), false);
  assert.equal(binary.containsPath('/work/repo', '/work/repo/x', 'linux'), true);
  assert.equal(binary.containsPath('/work/repo', '/work/repository/x', 'linux'), false);
});

test('version --json must list protocol 1', async t => {
  const answers = [];
  fakeSpawn(t, (_command, args, child) => {
    assert.deepEqual(args, ['version', '--json']);
    const [exit, stdout] = answers.shift();
    child.finish(exit, stdout);
  });
  const signal = new AbortController().signal;
  answers.push([0, { version: '0.2.1', protocols: [1], hosts: [] }]);
  assert.equal(await binary.probeVersion('/opt/fictional/guardtrellis', os.tmpdir(), signal), '0.2.1');
  for (const answer of [
    [0, { version: '9.0.0', protocols: [2] }],
    [0, { version: '0.2.1' }],
    [0, { version: 'fictional text that is not a version', protocols: [1] }],
    [0, 'not json\n'],
    [2, { version: '0.2.1', protocols: [1] }],
  ]) {
    answers.push(answer);
    await assert.rejects(binary.probeVersion('/opt/fictional/guardtrellis', os.tmpdir(), signal), code('incompatible-binary'));
  }
});
