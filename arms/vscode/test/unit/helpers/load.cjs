// Load the compiled extension (out/) against a fresh `vscode` mock, and fake child processes.
'use strict';

const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const Module = require('node:module');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { createMock } = require('./vscode-mock.cjs');

const ARM = path.resolve(__dirname, '..', '..', '..');
const OUT = path.join(ARM, 'out');

function forgetCompiled() {
  for (const key of Object.keys(require.cache)) {
    if (key.startsWith(OUT + path.sep)) {
      delete require.cache[key];
    }
  }
}

/**
 * Require out/<name>.js with `vscode` resolving to a new mock. Returns the module and the mock;
 * `t.after` restores the loader.
 */
function load(t, name, mock = createMock()) {
  const original = Module._load;
  Module._load = function patched(request, parent, isMain) {
    if (request === 'vscode') {
      return mock.api;
    }
    return original.call(this, request, parent, isMain);
  };
  t.after(() => {
    Module._load = original;
    forgetCompiled();
  });
  forgetCompiled();
  return { module: require(path.join(OUT, `${name}.js`)), mock };
}

/**
 * Replace child_process.spawn with fake children. `answer(command, args, child)` may finish the
 * child at once; otherwise the test finishes it through `children`.
 */
function fakeSpawn(t, answer) {
  const children = [];
  const spawn = t.mock.method(childProcess, 'spawn', (command, args, options) => {
    const child = new EventEmitter();
    child.command = command;
    child.args = args;
    child.options = options;
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = t.mock.fn(() => true);
    child.input = () => {
      const chunk = child.stdin.read();
      return chunk === null ? '' : chunk.toString('utf8');
    };
    child.finish = (exit, stdout = '', stderr = '') => {
      setImmediate(() => {
        child.stdout.end(typeof stdout === 'string' || Buffer.isBuffer(stdout) ? stdout : `${JSON.stringify(stdout)}\n`);
        child.stderr.end(stderr);
        setImmediate(() => child.emit('close', exit));
      });
    };
    children.push(child);
    if (answer) {
      setImmediate(() => answer(command, args, child));
    }
    return child;
  });
  return { spawn, children };
}

/** What doctor --json answers when nothing is wrong. */
const CLEAN_DOCTOR = { ok: true, checks: [{ name: 'version', ok: true, info: false, message: 'guardtrellis 0.2.1', fix: null }] };

/** What `self-install` answers: --check, --dry-run (would-install, or `planned`), or a placement. */
function selfInstallAnswer(args, stablePath, planned = 'would-install') {
  const digest = args[args.indexOf('--manifest-sha256') + 1];
  if (args.includes('--check')) {
    return { status: 'intact', bundled_version: '0.2.1', manifest_sha256: digest, files: 1 };
  }
  const status = args.includes('--dry-run') ? planned : 'installed';
  return { status, stable_path: stablePath, version: '0.2.1', bundled_version: '0.2.1', previous_version: null };
}

/**
 * A version --json answer, self-install and doctor answers, then protocol answers from
 * `respond(request)`. `extra(command, args, child)` may answer anything else.
 */
function binaryAnswers(respond, version = { version: '0.2.1', protocols: [1] }, extra = undefined) {
  return (command, args, child) => {
    if (extra && extra(command, args, child) === true) {
      return;
    }
    if (args[0] === 'version') {
      child.finish(0, version);
      return;
    }
    if (args[0] === 'self-install') {
      child.finish(0, selfInstallAnswer(args, '/fictional/home/.local/share/guardtrellis/bin/guardtrellis'));
      return;
    }
    if (args[0] === 'doctor') {
      child.finish(0, CLEAN_DOCTOR);
      return;
    }
    if (args[0] === 'check') {
      const request = JSON.parse(child.input());
      const reply = respond(request, child);
      if (reply !== undefined) {
        child.finish(0, { version: 1, sdkVersion: '0.2.1', ...reply });
      }
    }
  };
}

/**
 * A bundled one-folder build in `extension`: the executable (`content`), its build manifest
 * and the record of the manifest's SHA-256. Returns the executable's path and the digest.
 */
function bundle(extension, content = 'fictional\n') {
  const { createHash } = require('node:crypto');
  const fs = require('node:fs');
  const name = process.platform === 'win32' ? 'guardtrellis.exe' : 'guardtrellis';
  const folder = path.join(extension, 'bin', 'guardtrellis');
  fs.mkdirSync(folder, { recursive: true });
  const executable = path.join(folder, name);
  fs.writeFileSync(executable, content, { mode: 0o755 });
  const manifest = `${JSON.stringify({
    schema: 1, version: '0.2.1', target: null,
    files: [{ path: name, sha256: createHash('sha256').update(content).digest('hex') }], links: [],
  })}\n`;
  fs.writeFileSync(path.join(folder, 'guardtrellis-manifest.json'), manifest);
  const digest = createHash('sha256').update(manifest).digest('hex');
  fs.writeFileSync(path.join(extension, 'guardtrellis-binary.json'), JSON.stringify({ manifest_sha256: digest, version: '0.2.1' }));
  return { executable, digest };
}

module.exports = { ARM, OUT, CLEAN_DOCTOR, load, fakeSpawn, binaryAnswers, bundle, createMock, selfInstallAnswer };
