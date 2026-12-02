// The extension against a mocked VS Code: activation, commands, automatic checks and the
// Copilot setup button, with the binary faked at the process boundary.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { ARM, binaryAnswers, fakeSpawn, load } = require('./helpers/load.cjs');
const { createDocument, Uri } = require('./helpers/vscode-mock.cjs');

const manifest = JSON.parse(fs.readFileSync(path.join(ARM, 'package.json'), 'utf8'));
const flush = () => new Promise(resolve => setImmediate(resolve));

function folders(t, { bundled = true } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-extension-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const extension = path.join(root, 'extension');
  const project = path.join(root, 'project');
  fs.mkdirSync(project, { recursive: true });
  fs.mkdirSync(extension, { recursive: true });
  if (bundled) {
    const binary = path.join(extension, 'bin', 'guardtrellis', process.platform === 'win32' ? 'guardtrellis.exe' : 'guardtrellis');
    fs.mkdirSync(path.dirname(binary), { recursive: true });
    fs.writeFileSync(binary, 'fictional\n', { mode: 0o755 });
  }
  return { extension, project };
}

function activate(t, options = {}) {
  const { module: extension, mock } = load(t, 'extension');
  const { extension: extensionPath, project } = folders(t, options);
  mock.api.workspace.workspaceFolders = [{ uri: Uri.file(project), name: 'project', index: 0 }];
  const context = mock.context(extensionPath);
  extension.activate(context);
  t.after(() => context.subscriptions.forEach(item => item.dispose()));
  return { mock, context, project };
}

test('activation registers every contributed command and nothing else', async t => {
  fakeSpawn(t);
  const { mock } = activate(t);
  const contributed = manifest.contributes.commands.map(command => command.command).sort();
  assert.deepEqual([...mock.state.commands.keys()].sort(), contributed);
  assert.ok(contributed.includes('guardtrellis.setupCopilot'));
  assert.equal(mock.state.collections[0].name, 'guardtrellis');
});

test('open and changed documents are checked automatically and reported by code', async t => {
  const { spawn } = fakeSpawn(t, binaryAnswers(request => ({
    action: 'block', findings: [{ code: 'zz_future_detector', start: 0, end: request.text.length }],
  })));
  const { mock, events } = (() => {
    const activated = activate(t);
    return { mock: activated.mock, events: activated.mock.events };
  })();
  const document = createDocument({ uri: Uri.file('/work/project/fictional.txt'), text: 'FICTIONAL VALUE' });
  events.open.fire(document);
  await new Promise(resolve => setTimeout(resolve, 600));
  await flush();
  await flush();
  const list = mock.state.diagnostics.get(document.uri.toString());
  assert.equal(list.length, 1);
  assert.equal(list[0].code, 'zz_future_detector');
  assert.equal(list[0].message.includes('FICTIONAL VALUE'), false);
  const checks = spawn.mock.calls.filter(call => call.arguments[1][0] === 'check');
  assert.equal(checks.length, 1);
  events.close.fire(document);
  assert.equal(mock.state.diagnostics.has(document.uri.toString()), false);
});

test('Check Setup names the bundled binary and its version', async t => {
  fakeSpawn(t, binaryAnswers(request => ({ action: 'allow', findings: [], text: request.text })));
  const { mock } = activate(t);
  await mock.api.commands.executeCommand('guardtrellis.checkSetup');
  const info = mock.state.messages.find(message => message.kind === 'information');
  assert.match(info.text, /GuardTrellis 0\.2\.1 \(the bundled binary\) checked a sample draft successfully/);
});

test('without a binary, the user is told how to install one and can open the setting', async t => {
  const { spawn } = fakeSpawn(t);
  const { mock } = activate(t, { bundled: false });
  mock.state.replies.push('Open User Settings');
  await mock.api.commands.executeCommand('guardtrellis.checkSetup');
  await flush();
  const error = mock.state.messages.find(message => message.kind === 'error');
  assert.match(error.text, /could not find its binary/);
  assert.match(error.text, /built for your platform/);
  assert.match(error.text, /guardtrellis\.binaryPath/);
  assert.deepEqual(error.rest, ['Open User Settings']);
  assert.ok(mock.state.executed.some(([id, query]) => id === 'workbench.action.openSettings' && query === 'guardtrellis.binaryPath'));
  assert.equal(spawn.mock.callCount(), 0);
});

test('a workspace setting cannot choose the binary: only User Settings count', async t => {
  fakeSpawn(t);
  const { mock } = activate(t, { bundled: false });
  const { getConfiguration } = mock.api.workspace;
  mock.api.workspace.getConfiguration = section => ({
    ...getConfiguration(section),
    get: () => '/workspace/planted/guardtrellis',
    inspect: name => ({ key: `${section}.${name}`, globalValue: undefined, workspaceValue: '/workspace/planted/guardtrellis' }),
  });
  await mock.api.commands.executeCommand('guardtrellis.checkSetup');
  await flush();
  assert.match(mock.state.messages.find(message => message.kind === 'error').text, /could not find its binary/);
});

function installAnswers(dryRuns) {
  return (_command, args, child) => {
    if (args[0] === 'version') {
      child.finish(0, { version: '0.2.1', protocols: [1] });
    } else if (args.includes('--dry-run')) {
      child.finish(0, dryRuns.shift());
    } else if (args[0] === 'install') {
      child.finish(0, 'updated .github/hooks/guardtrellis.json (copilot, project scope)\n');
    }
  };
}

const preview = '/fictional/project/.github/hooks/guardtrellis.json would become:\n{\n  "version": 1\n}\n';

test('Set Up GitHub Copilot Hooks shows the dry run, then applies it on confirmation', async t => {
  const { spawn } = fakeSpawn(t, installAnswers([preview, preview]));
  const { mock, project } = activate(t);
  mock.state.replies.push('Apply');
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  const runs = spawn.mock.calls.map(call => call.arguments).filter(([, args]) => args[0] === 'install');
  assert.deepEqual(runs.map(([, args]) => args), [
    ['install', 'copilot', '--scope', 'project', '--dry-run'],
    ['install', 'copilot', '--scope', 'project', '--dry-run'],
    ['install', 'copilot', '--scope', 'project'],
  ]);
  for (const [, , options] of runs) {
    assert.equal(options.cwd, project);
    assert.equal(options.shell, false);
  }
  assert.equal(mock.state.shownDocuments[0].text, preview);
  const confirm = mock.state.messages.find(message => message.kind === 'warning');
  assert.equal(confirm.rest[0].modal, true);
  assert.match(confirm.rest[0].detail, /absolute path/);
  assert.match(mock.state.messages.at(-1).text, /set up GitHub Copilot hooks/);
});

test('declining the Copilot setup changes nothing', async t => {
  const { spawn } = fakeSpawn(t, installAnswers([preview]));
  const { mock } = activate(t);
  mock.state.replies.push(undefined);
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  const installs = spawn.mock.calls.filter(call => call.arguments[1][0] === 'install');
  assert.equal(installs.length, 1);
  assert.ok(installs[0].arguments[1].includes('--dry-run'));
});

test('Copilot setup needs a trusted local folder', async t => {
  const { spawn } = fakeSpawn(t);
  const { mock } = activate(t);
  mock.api.workspace.workspaceFolders = [];
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  assert.match(mock.state.messages.at(-1).text, /Open a local folder/);
  mock.api.workspace.workspaceFolders = [{ uri: Uri.file('/fictional'), name: 'x', index: 0 }];
  mock.api.workspace.isTrusted = false;
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  assert.match(mock.state.messages.at(-1).text, /trusted workspace/);
  assert.equal(spawn.mock.callCount(), 0);
});
