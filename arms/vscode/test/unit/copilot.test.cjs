// The Copilot setup button: dry run first, apply only what the user reviewed.
'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const copilot = require('../../out/copilot.js');

const preview = '/work/project/.github/hooks/guardtrellis.json would become:\n{\n  "version": 1\n}\n';

function runner(script) {
  const calls = [];
  const run = async (args, cwd, signal) => {
    calls.push({ args: [...args], cwd, signal });
    const [exitCode, stdout = '', stderr = ''] = script.shift();
    return { exitCode, stdout: Buffer.from(stdout), stderr: Buffer.from(stderr) };
  };
  return { run, calls };
}

test('the dry run is guardtrellis install copilot --scope project --dry-run in the project folder', async () => {
  const { run, calls } = runner([[0, preview]]);
  const signal = new AbortController().signal;
  assert.deepEqual(await copilot.plan(run, '/work/project', signal), { kind: 'change', preview });
  assert.deepEqual(calls, [{ args: ['install', 'copilot', '--scope', 'project', '--dry-run'], cwd: '/work/project', signal }]);
});

test('nothing to change, and refusals, are reported as such', async () => {
  const signal = new AbortController().signal;
  const unchanged = runner([[0, '/work/project/.github/hooks/guardtrellis.json: no change\n']]);
  assert.equal((await copilot.plan(unchanged.run, '/work/project', signal)).kind, 'unchanged');
  const refused = runner([[1, '', 'guardtrellis install: a GuardTrellis plugin\n is already active\n']]);
  assert.deepEqual(await copilot.plan(refused.run, '/work/project', signal), {
    kind: 'refused', message: 'guardtrellis install: a GuardTrellis plugin is already active',
  });
  const silent = runner([[0, '']]);
  assert.deepEqual(await copilot.plan(silent.run, '/work/project', signal), { kind: 'refused', message: '' });
});

test('applying re-runs the dry run, then installs without --dry-run', async () => {
  const { run, calls } = runner([[0, preview], [0, 'updated /work/project/.github/hooks/guardtrellis.json (copilot, project scope)\n']]);
  const result = await copilot.apply(run, '/work/project', preview, new AbortController().signal);
  assert.equal(result.ok, true);
  assert.deepEqual(calls.map(call => call.args), [
    ['install', 'copilot', '--scope', 'project', '--dry-run'],
    ['install', 'copilot', '--scope', 'project'],
  ]);
});

test('a plan that changed since the user reviewed it is not applied', async () => {
  const { run, calls } = runner([[0, `${preview}different\n`]]);
  assert.deepEqual(await copilot.apply(run, '/work/project', preview, new AbortController().signal),
    { ok: false, message: '', changed: true });
  assert.equal(calls.length, 1);
});

test('a refused install is reported with a short message', async () => {
  const long = 'x'.repeat(2_000);
  const { run } = runner([[0, preview], [1, '', long]]);
  const result = await copilot.apply(run, '/work/project', preview, new AbortController().signal);
  assert.equal(result.ok, false);
  assert.ok(result.message.length <= 600);
  assert.equal(copilot.shortMessage(Buffer.from([0xff, 0xfe])), '');
});
