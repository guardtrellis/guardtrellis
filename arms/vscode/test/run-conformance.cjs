#!/usr/bin/env node
// Run the conformance suite's protocol cases (tests/conformance/run.py) through the extension's
// protocol client, by way of test/conformance-adapter.cjs.
//
//   GUARDTRELLIS_TEST_BINARY=/abs/guardtrellis [GT_CONFORMANCE_PYTHON=python3] npm run test:conformance
//
// The suite needs Python 3.11+ with jsonschema (the SDK's dev environment has it).
'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ARM = path.resolve(__dirname, '..');
const SUITE = path.resolve(ARM, '..', '..', 'tests', 'conformance', 'run.py');
const ADAPTER = path.join(__dirname, 'conformance-adapter.cjs');

// run.py splits --command with shlex: single quotes keep Windows backslashes as they are.
function quote(value) {
  return `'${value.replaceAll("'", "'\"'\"'")}'`;
}

function main() {
  const binary = process.env.GUARDTRELLIS_TEST_BINARY || '';
  if (!path.isAbsolute(binary)) {
    throw new Error('Set GUARDTRELLIS_TEST_BINARY to the absolute path of a guardtrellis binary.');
  }
  const python = process.env.GT_CONFORMANCE_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-conformance-'));
  const report = path.join(scratch, 'report.json');
  try {
    const command = [process.execPath, ADAPTER, binary].map(quote).join(' ');
    const result = spawnSync(python, [SUITE, '--command', command, '--only', '^protocol\\.', '--report', report], {
      stdio: 'inherit', timeout: 600_000,
    });
    if (result.error) {
      throw result.error;
    }
    if (result.status !== 0) {
      throw new Error(`the conformance suite failed (exit ${result.status})`);
    }
    const counts = JSON.parse(fs.readFileSync(report, 'utf8')).counts;
    if (counts.passed === 0 || counts.failed !== 0 || counts.skipped !== 0) {
      throw new Error(`unexpected conformance counts: ${JSON.stringify(counts)}`);
    }
    console.log(`protocol conformance through the extension's client: ${counts.passed} passed`);
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
}

try {
  main();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
