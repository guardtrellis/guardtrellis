// The status bar: a binary that cannot be used stays visible until fixed.
'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { load } = require('./helpers/load.cjs');

test('not checking beats problems, which beat ok; each points at its fix', t => {
  const { module: status, mock } = load(t, 'status');
  const item = mock.api.window.createStatusBarItem('guardtrellis.status');
  const bar = new status.Status(item);
  assert.equal(item.visible, true);
  assert.equal(bar.state, 'ok');
  assert.equal(item.text, '$(shield) GuardTrellis');
  bar.setProblems(2);
  assert.equal(bar.state, 'problems');
  assert.equal(item.text, '$(warning) GuardTrellis: 2 setup problems');
  assert.equal(item.command, 'guardtrellis.showSetupReport');
  bar.setUnavailable('the GuardTrellis binary is missing');
  assert.equal(bar.state, 'not-checking');
  assert.equal(item.text, '$(error) GuardTrellis: not checking');
  assert.match(item.tooltip, /binary is missing/);
  assert.equal(item.command, 'guardtrellis.checkSetup');
  assert.equal(item.backgroundColor.id, 'statusBarItem.errorBackground');
  bar.setUnavailable(undefined);
  bar.setProblems(0);
  bar.setChecking(false);
  assert.equal(bar.state, 'ok');
  assert.match(item.tooltip, /automatic checks are off/);
  bar.dispose();
  assert.equal(item.disposed, true);
});
