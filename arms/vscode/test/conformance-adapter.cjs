#!/usr/bin/env node
// A guardtrellis stand-in for tests/conformance/run.py that answers every `check` through the
// extension's own protocol client (out/), so the conformance suite's protocol cases hold the
// client to docs/spec as well as the binary:
//
//   node test/conformance-adapter.cjs <guardtrellis binary> <guardtrellis arguments...>
//
// A request the client would send itself goes through GuardTrellisClient.check (version probe,
// request encoding, process limits, response parsing). Anything else (an unknown key, a
// malformed request, another protocol number) goes to the binary through the client's process
// runner, and its answer through the client's response reader. The answer is written back as
// the client understood it; a response the client refuses exits 70, which fails the case.
// Other commands (`version --json`) pass straight through.
'use strict';

const path = require('node:path');
const { GuardTrellisClient } = require('../out/client.js');
const { CHECK_ARGS, CHECK_TIMEOUT_MS, CheckError, encodeRequest, MAX_RESPONSE_BYTES, MAX_STDERR_BYTES, readExchange } = require('../out/protocol.js');
const { childEnvironment, runProcess } = require('../out/process.js');

const REFUSED = 70;

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on('data', chunk => chunks.push(chunk));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks)));
    process.stdin.on('error', reject);
  });
}

function wire(result) {
  const response = { version: 1, sdkVersion: result.sdkVersion, action: result.action, findings: result.findings };
  if (result.text !== undefined) {
    response.text = result.text;
  }
  return `${JSON.stringify(response)}\n`;
}

function typedRequest(raw) {
  try {
    const value = JSON.parse(raw.toString('utf8'));
    encodeRequest(value);
    return value;
  } catch {
    return undefined;
  }
}

function requestText(raw) {
  try {
    const value = JSON.parse(raw.toString('utf8'));
    return typeof value.text === 'string' ? value.text : '';
  } catch {
    return '';
  }
}

async function run(binary, args) {
  const signal = new AbortController().signal;
  const isCheck = args[0] === 'check';
  const input = await readStdin();
  if (!isCheck) {
    const result = await runProcess(binary, args, {
      input, cwd: process.cwd(), env: process.env, timeoutMs: 60_000,
      limits: { stdout: MAX_RESPONSE_BYTES, stderr: MAX_STDERR_BYTES }, signal,
    });
    process.stdout.write(result.stdout);
    process.stderr.write(result.stderr);
    return result.exitCode;
  }
  const typed = args.length === CHECK_ARGS.length && args.every((arg, index) => arg === CHECK_ARGS[index])
    ? typedRequest(input) : undefined;
  if (typed) {
    const client = new GuardTrellisClient(async () => ({ path: binary, source: 'configured' }));
    process.stdout.write(wire(await client.check(typed, signal)));
    return 0;
  }
  const result = await runProcess(binary, args, {
    input, cwd: process.cwd(), env: childEnvironment(), timeoutMs: CHECK_TIMEOUT_MS,
    limits: { stdout: MAX_RESPONSE_BYTES, stderr: MAX_STDERR_BYTES }, signal,
  });
  if (result.exitCode === 2 && result.stdout.length === 0) {
    return 2; // the binary rejected the request and wrote nothing; so does the client
  }
  process.stdout.write(wire(readExchange(result, requestText(input))));
  return result.exitCode;
}

const [binary, ...args] = process.argv.slice(2);
if (!binary || !path.isAbsolute(binary)) {
  console.error('usage: conformance-adapter.cjs <absolute path to guardtrellis> <arguments...>');
  process.exit(2);
}
run(binary, args).then(code => { process.exitCode = code; }, error => {
  const reason = error instanceof CheckError ? error.code : 'unexpected error';
  console.error(`conformance-adapter: the extension's client refused the exchange (${reason})`);
  process.exitCode = REFUSED;
});
