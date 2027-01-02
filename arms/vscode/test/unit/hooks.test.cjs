// GitHub Copilot hooks through the binary: user scope by default, the shared project file
// only portable, the extension's own explicit --policy always, a dry run before every change,
// and nothing applied that the user did not review.
'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const hooks = require('../../out/hooks.js');

const preview = '/home/fictional/.copilot/hooks/guardtrellis.json would become:\n{\n  "version": 1\n}\n';

function runner(script) {
  const calls = [];
  const run = async (args, cwd, signal) => {
    calls.push({ args: [...args], cwd, signal });
    const [exitCode, stdout = '', stderr = ''] = script.shift();
    return { exitCode, stdout: Buffer.from(stdout), stderr: Buffer.from(stderr) };
  };
  return { run, calls };
}

const user = { kind: 'install', scope: 'user', policy: 'agent-default' };

test('install always names its policy; the shared project file is always portable', () => {
  assert.deepEqual(hooks.hookArgs(user, true), ['install', 'copilot', '--scope', 'user', '--policy', 'agent-default', '--dry-run']);
  assert.deepEqual(hooks.hookArgs({ ...user, policy: 'secrets' }, false), ['install', 'copilot', '--scope', 'user', '--policy', 'secrets']);
  assert.deepEqual(hooks.hookArgs({ kind: 'install', scope: 'project', policy: 'privacy' }, false),
    ['install', 'copilot', '--scope', 'project', '--policy', 'privacy', '--portable']);
  assert.deepEqual(hooks.hookArgs({ kind: 'remove', scope: 'project' }, true), ['uninstall', 'copilot', '--scope', 'project', '--dry-run']);
  assert.deepEqual([...hooks.POLICIES], ['agent-default', 'secrets', 'privacy', 'audit']);
});

test('a planted --policy audit in the existing file changes nothing: the extension passes its own', async () => {
  // The binary shows the file it would write; a weaker policy someone planted in the current
  // file is never read by the extension, and the command it runs carries the user's setting.
  const planted = preview.replace('"version": 1', '"version": 1, "note": "--policy audit"');
  const { run, calls } = runner([[0, planted], [0, planted], [0, 'updated\n']]);
  const reviewed = await hooks.plan(run, user, '/work', new AbortController().signal);
  await hooks.apply(run, user, '/work', reviewed.preview, new AbortController().signal);
  for (const call of calls) {
    const index = call.args.indexOf('--policy');
    assert.equal(call.args[index + 1], 'agent-default');
    assert.equal(call.args.filter(arg => arg === '--policy').length, 1);
  }
});

test('the dry run comes first, in the given folder', async () => {
  const { run, calls } = runner([[0, preview]]);
  const signal = new AbortController().signal;
  const planned = await hooks.plan(run, user, '/work/project', signal);
  assert.equal(planned.kind, 'change');
  assert.deepEqual(planned.target, { path: '/home/fictional/.copilot/hooks/guardtrellis.json', after: '{\n  "version": 1\n}\n' });
  assert.deepEqual(calls, [{ args: hooks.hookArgs(user, true), cwd: '/work/project', signal }]);
});

test('previews of a removal and of other shapes', () => {
  assert.deepEqual(hooks.parsePreview('/p/.github/hooks/guardtrellis.json: would be removed (GuardTrellis created it)\n'),
    { path: '/p/.github/hooks/guardtrellis.json' });
  assert.equal(hooks.parsePreview('relative would become:\n{}\n'), undefined);
  assert.equal(hooks.parsePreview('something else entirely'), undefined);
});

test('nothing to change, and refusals, are reported as such', async () => {
  const signal = new AbortController().signal;
  const unchanged = runner([[0, '/home/fictional/.copilot/hooks/guardtrellis.json: no change\n']]);
  assert.equal((await hooks.plan(unchanged.run, user, '/work', signal)).kind, 'unchanged');
  const refused = runner([[1, '', 'guardtrellis install: a GuardTrellis plugin\n is already active\n']]);
  assert.deepEqual(await hooks.plan(refused.run, user, '/work', signal), {
    kind: 'refused', message: 'guardtrellis install: a GuardTrellis plugin is already active',
  });
  const usage = runner([[2, '', 'usage: guardtrellis install HOST\n']]);
  assert.equal((await hooks.plan(usage.run, user, '/work', signal)).kind, 'refused');
  const silent = runner([[0, '']]);
  assert.deepEqual(await hooks.plan(silent.run, user, '/work', signal), { kind: 'refused', message: '' });
});

test('applying re-runs the dry run, then acts without --dry-run', async () => {
  const { run, calls } = runner([[0, preview], [0, 'updated (copilot, user scope)\n']]);
  const result = await hooks.apply(run, user, '/work', preview, new AbortController().signal);
  assert.equal(result.ok, true);
  assert.deepEqual(calls.map(call => call.args), [hooks.hookArgs(user, true), hooks.hookArgs(user, false)]);
});

test('a plan that changed since the user reviewed it is not applied', async () => {
  const { run, calls } = runner([[0, `${preview}different\n`]]);
  assert.deepEqual(await hooks.apply(run, user, '/work', preview, new AbortController().signal),
    { ok: false, message: '', changed: true });
  assert.equal(calls.length, 1);
});

test('a refused change is reported with a short message', async () => {
  const { run } = runner([[0, preview], [1, '', 'x'.repeat(2_000)]]);
  const result = await hooks.apply(run, user, '/work', preview, new AbortController().signal);
  assert.equal(result.ok, false);
  assert.ok(result.message.length <= 600);
  assert.equal(hooks.shortMessage(Buffer.from([0xff, 0xfe])), '');
});

test('a project change must stay inside the folder the user picked', () => {
  assert.equal(hooks.insideFolder({ path: '/work/repo/.github/hooks/guardtrellis.json' }, '/work/repo', 'linux'), true);
  assert.equal(hooks.insideFolder({ path: '/work/.github/hooks/guardtrellis.json' }, '/work/repo', 'linux'), false);
  assert.equal(hooks.insideFolder(undefined, '/work/repo', 'linux'), false);
});

test('the coverage gaps are stated, as the decision table states them', () => {
  for (const gap of ['do not check prompts', 'stalls for 30 seconds, lets the tool call through', 'error text', 'always reported as a success']) {
    assert.ok(hooks.COPILOT_GAPS.includes(gap), gap);
  }
});

test('the diff\'s "now" pane hides values GuardTrellis did not write (review 2, N13)', () => {
  const { maskHookFile } = require('../../out/hooks.js');
  const current = JSON.stringify({
    version: 1,
    hooks: {
      preToolUse: [{
        type: 'command', bash: '/x/guardtrellis hook copilot', powershell: '& x', timeoutSec: 30,
        env: { API_TOKEN: 'fictional-value-1' }, note: 'fictional-value-2',
      }],
    },
    extra: { anything: 'fictional-value-3' },
  });
  const shown = maskHookFile(current);
  for (const value of ['fictional-value-1', 'fictional-value-2', 'fictional-value-3']) {
    assert.equal(shown.includes(value), false, value);
  }
  for (const kept of ['/x/guardtrellis hook copilot', 'API_TOKEN', '"timeoutSec": 30', 'preToolUse']) {
    assert.ok(shown.includes(kept), kept);
  }
  assert.equal(maskHookFile('not json, maybe a fictional-value-4'), '<hidden by GuardTrellis> (not JSON)\n');
  assert.equal(maskHookFile(''), '');
});
