// The extension against a mocked VS Code: activation (self-install, doctor), commands,
// automatic checks, the status bar, and the hooks commands, with the binary faked at the
// process boundary.
'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { ARM, CLEAN_DOCTOR, bundle, fakeSpawn, load, selfInstallAnswer } = require('./helpers/load.cjs');
const { createDocument, Uri } = require('./helpers/vscode-mock.cjs');

const manifest = JSON.parse(fs.readFileSync(path.join(ARM, 'package.json'), 'utf8'));
const flush = async (times = 6) => {
  for (let index = 0; index < times; index++) {
    await new Promise(resolve => setImmediate(resolve));
  }
};
const EXE = process.platform === 'win32' ? 'guardtrellis.exe' : 'guardtrellis';
const CONTENT = 'fictional\n';

function folders(t, { bundled = true, git = true } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gt-vscode-extension-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const extension = path.join(root, 'extension');
  const project = path.join(root, 'project');
  const stable = path.join(root, 'home', '.local', 'share', 'guardtrellis', 'bin', EXE);
  fs.mkdirSync(git ? path.join(project, '.git') : project, { recursive: true });
  fs.mkdirSync(extension, { recursive: true });
  fs.mkdirSync(path.dirname(stable), { recursive: true });
  fs.writeFileSync(stable, CONTENT, { mode: 0o755 });
  const digest = bundled ? bundle(extension, CONTENT).digest : undefined;
  return { root, extension, project, stable, digest };
}

/** A fake binary: version, self-install (to `stable`), doctor, check, install/uninstall. */
function binary(t, places, options = {}) {
  const hooks = options.hooks ?? [];
  return fakeSpawn(t, (_command, args, child) => {
    switch (args[0]) {
      case 'version':
        child.finish(0, { version: '0.2.1', protocols: [1] });
        return;
      case 'self-install':
        if (options.placeFails && !args.includes('--check') && !args.includes('--dry-run')) {
          child.finish(1, '', 'guardtrellis self-install: fictional refusal\n');
        } else if (options.foreign && !args.includes('--check')) {
          child.finish(0, { status: 'foreign', stable_path: places.stable, version: '0.1.9', bundled_version: '0.2.1', previous_version: '0.1.9' });
        } else {
          child.finish(0, selfInstallAnswer(args, places.stable));
        }
        return;
      case 'doctor':
        child.finish(options.doctor ? 1 : 0, options.doctor ?? CLEAN_DOCTOR);
        return;
      case 'check': {
        const request = JSON.parse(child.input());
        child.finish(0, { version: 1, sdkVersion: '0.2.1', ...(options.check ?? (() => ({ action: 'allow', findings: [], text: request.text })))(request) });
        return;
      }
      default:
        child.finish(...(hooks.shift() ?? [0, 'done\n']));
    }
  });
}

function activate(t, places, { consent = 'allowed' } = {}) {
  const { module: extension, mock } = load(t, 'extension');
  mock.api.workspace.workspaceFolders = [{ uri: Uri.file(places.project), name: 'project', index: 0 }];
  if (consent !== undefined) {
    mock.state.globalState.set('guardtrellis.stablePathConsent', consent);
  }
  const context = mock.context(places.extension);
  mock.ready = extension.activate(context).ready;
  mock.dispose = () => context.subscriptions.splice(0).forEach(item => item.dispose());
  t.after(mock.dispose);
  return mock;
}

const commandsOf = spawn => spawn.mock.calls.map(call => [call.arguments[0], call.arguments[1]]);

test('activation registers every contributed command and nothing else', async t => {
  const places = folders(t);
  binary(t, places);
  const mock = activate(t, places);
  const contributed = manifest.contributes.commands.map(command => command.command).sort();
  assert.deepEqual([...mock.state.commands.keys()].sort(), contributed);
  for (const id of ['guardtrellis.setupCopilot', 'guardtrellis.setupCopilotProject', 'guardtrellis.removeHooks', 'guardtrellis.showSetupReport']) {
    assert.ok(contributed.includes(id), id);
  }
  assert.equal(mock.state.collections[0].name, 'guardtrellis');
  await flush();
});

test('activation verifies the bundled binary, places it at the stable path and runs doctor', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places);
  const mock = activate(t, places);
  await mock.ready;
  const calls = commandsOf(spawn);
  const bundled = path.join(places.extension, 'bin', 'guardtrellis', EXE);
  // The build is checked file by file (the manifest here, the rest by the binary), then the
  // version; a dry run first, and the placement the user allowed.
  assert.deepEqual(calls[0], [bundled, ['self-install', '--check', '--manifest-sha256', places.digest, '--json']]);
  assert.deepEqual(calls[1], [bundled, ['version', '--json']]);
  assert.deepEqual(calls[2], [bundled, ['self-install', '--manifest-sha256', places.digest, '--json', '--dry-run']]);
  assert.deepEqual(calls[3], [bundled, ['self-install', '--manifest-sha256', places.digest, '--json']]);
  // doctor runs the stable binary, with PATH; nothing else gets PATH.
  const doctor = spawn.mock.calls.find(call => call.arguments[1][0] === 'doctor');
  assert.equal(doctor.arguments[0], places.stable);
  assert.notEqual(doctor.arguments[2].env.PATH, undefined);
  for (const call of spawn.mock.calls.filter(item => item.arguments[1][0] !== 'doctor')) {
    assert.equal(call.arguments[2].env.PATH, undefined);
  }
  const [item] = mock.state.statusItems;
  assert.equal(item.text, '$(shield) GuardTrellis');
  assert.equal(mock.state.messages.length, 0);
});

for (const tamper of ['executable', 'manifest']) {
  test(`a bundled build whose ${tamper} changed is never run, and the status bar says so`, async t => {
    const places = folders(t);
    const file = tamper === 'executable' ? EXE : 'guardtrellis-manifest.json';
    fs.appendFileSync(path.join(places.extension, 'bin', 'guardtrellis', file), ' ');
    const { spawn } = binary(t, places);
    const mock = activate(t, places);
    await mock.ready;
    assert.equal(spawn.mock.callCount(), 0);
    assert.equal(mock.state.statusItems[0].text, '$(error) GuardTrellis: not checking');
    assert.match(mock.state.statusItems[0].tooltip, /failed its build check/);
  });
}

test('a bundled build the binary finds changed (its own check) is not used', async t => {
  const places = folders(t);
  const { spawn } = fakeSpawn(t, (_command, args, child) => {
    child.finish(args[0] === 'self-install' ? 1 : 0, args[0] === 'version' ? { version: '0.2.1', protocols: [1] } : '',
      'guardtrellis self-install: the bundle does not check out\n');
  });
  const mock = activate(t, places);
  await mock.ready;
  assert.deepEqual(spawn.mock.calls.map(call => call.arguments[1][1]), ['--check']);
  assert.equal(mock.state.statusItems[0].text, '$(error) GuardTrellis: not checking');
});

test('the stable path is written only after the user allows it, asked once', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places);
  const mock = activate(t, places, { consent: null });
  mock.state.globalState.delete('guardtrellis.stablePathConsent');
  mock.state.replies.push('Allow');
  await mock.ready;
  const asked = mock.state.messages.filter(message => message.kind === 'information');
  assert.equal(asked.length, 1);
  assert.ok(asked[0].text.includes(places.stable));
  assert.deepEqual(asked[0].rest, ['Allow', 'Not now']);
  assert.equal(mock.state.globalState.get('guardtrellis.stablePathConsent'), 'allowed');
  const writes = spawn.mock.calls.filter(call => call.arguments[1][0] === 'self-install'
    && !call.arguments[1].includes('--dry-run') && !call.arguments[1].includes('--check'));
  assert.equal(writes.length, 1, 'placed once allowed');
});

test('"Not now" writes nothing and is not asked again on start-up', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places);
  const mock = activate(t, places, { consent: null });
  mock.state.globalState.delete('guardtrellis.stablePathConsent');
  mock.state.replies.push('Not now');
  await mock.ready;
  assert.equal(mock.state.globalState.get('guardtrellis.stablePathConsent'), 'declined');
  const selfInstalls = spawn.mock.calls.filter(call => call.arguments[1][0] === 'self-install').map(call => call.arguments[1]);
  assert.ok(selfInstalls.every(args => args.includes('--dry-run') || args.includes('--check')), 'nothing written');
  assert.equal(mock.state.statusItems[0].text, '$(warning) GuardTrellis: 1 setup problem');
  // A command that needs the stable path asks again, in a dialog; declining writes nothing.
  mock.state.replies.push(undefined);
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  const dialog = mock.state.messages.find(message => message.kind === 'warning' && message.rest[0]?.modal);
  assert.match(dialog.text, /Allow GuardTrellis to place its binary/);
  assert.equal(spawn.mock.calls.filter(call => call.arguments[1][0] === 'install').length, 0);
});

test('a GuardTrellis the user installed another way is used, never replaced, and nothing is asked', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places, { foreign: true });
  const mock = activate(t, places, { consent: null });
  mock.state.globalState.delete('guardtrellis.stablePathConsent');
  await mock.ready;
  assert.equal(mock.state.messages.length, 0);
  const selfInstalls = spawn.mock.calls.filter(call => call.arguments[1][0] === 'self-install').map(call => call.arguments[1]);
  assert.ok(selfInstalls.every(args => args.includes('--dry-run') || args.includes('--check')));
  const doctor = spawn.mock.calls.find(call => call.arguments[1][0] === 'doctor');
  assert.equal(doctor.arguments[0], places.stable, 'hooks and doctor use the installed CLI');
  await mock.api.commands.executeCommand('guardtrellis.showSetupReport');
  const shown = mock.state.shownDocuments.at(-1);
  // Review 2, N5: the version shown is the one at the stable path, not the bundled one.
  assert.ok(shown.text.includes(`Hooks use the GuardTrellis you installed at ${places.stable} (0.1.9)`));
});

test('settings changes re-check the binary only for guardtrellis.binaryPath, once per burst', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places);
  const mock = activate(t, places);
  await mock.ready;
  const count = () => spawn.mock.calls.filter(call => call.arguments[1].includes('--dry-run')).length;
  const before = count();
  const change = name => mock.events.configuration.fire({ affectsConfiguration: key => name === key || name.startsWith(`${key}.`) });
  change('guardtrellis.autoCheck.policy');
  change('guardtrellis.hooks.policy');
  for (let index = 0; index < 3; index++) {
    change('guardtrellis.binaryPath');
  }
  await new Promise(resolve => setTimeout(resolve, 1_700));
  await flush(12);
  assert.equal(count() - before, 1);
});

test('doctor problems are surfaced in the status bar and once as a notification', async t => {
  const places = folders(t);
  binary(t, places, {
    doctor: { ok: false, checks: [{ name: 'copilot binary', ok: false, info: false, message: 'hooks call a binary that is missing: /old', fix: 'reinstall' }] },
  });
  const mock = activate(t, places);
  await mock.ready;
  assert.equal(mock.state.statusItems[0].text, '$(warning) GuardTrellis: 1 setup problem');
  const warnings = mock.state.messages.filter(message => message.kind === 'warning');
  assert.equal(warnings.length, 1);
  assert.match(warnings[0].text, /copilot binary: hooks call a binary that is missing/);
});

test('open and changed documents are checked automatically and reported by code', async t => {
  const places = folders(t);
  const sent = [];
  const { spawn } = binary(t, places, {
    check: request => {
      sent.push(request);
      return { action: 'block', findings: [{ code: 'zz_future_detector', start: 0, end: request.text.length }] };
    },
  });
  const mock = activate(t, places);
  const document = createDocument({ uri: Uri.file(path.join(places.project, 'fictional.txt')), text: 'FICTIONAL VALUE' });
  mock.events.open.fire(document);
  await new Promise(resolve => setTimeout(resolve, 600));
  await flush();
  const list = mock.state.diagnostics.get(document.uri.toString());
  assert.equal(list.length, 1);
  assert.equal(list[0].code, 'zz_future_detector');
  assert.equal(list[0].message.includes('FICTIONAL VALUE'), false);
  const checks = spawn.mock.calls.filter(call => call.arguments[1][0] === 'check');
  assert.equal(checks.length, 1);
  // An automatic check of a file's content, in its workspace folder (the project's config).
  assert.equal(sent[0].automatic, true);
  assert.equal(sent[0].stage, 'retrieval');
  assert.equal(checks[0].arguments[2].cwd, places.project);
  mock.events.close.fire(document);
  assert.equal(mock.state.diagnostics.has(document.uri.toString()), false);
});

// --- Checked drafts: what an incomplete, expired or discarded draft leaves behind ----------

const INCOMPLETE = [{ code: 'coverage_partial_fictional', start: 0, end: 0 }];

/** A source editor with a selection, a draft checked from it, and the checked copy shown. */
async function draftSetup(t) {
  const places = folders(t);
  const answers = [];
  binary(t, places, { check: request => (answers.shift() ?? (() => ({ action: 'allow', findings: [], text: request.text })))(request) });
  const mock = activate(t, places);
  await mock.ready;
  const { Position, Selection } = mock.api;
  const source = createDocument({ uri: Uri.file(path.join(places.project, 'draft.txt')), text: 'Fictional draft to send' });
  const selection = new Selection(new Position(0, 0), new Position(0, source.text.length));
  const sourceEditor = { document: source, selection, selections: [selection] };
  const context = key => mock.state.executed.filter(([id, name]) => id === 'setContext' && name === key).at(-1)?.[2];
  const focus = document => {
    mock.api.window.activeTextEditor = document === source ? sourceEditor : { document, selection, selections: [selection] };
    mock.events.activeEditor.fire(mock.api.window.activeTextEditor);
  };
  const prepare = async () => {
    focus(source);
    await mock.api.commands.executeCommand('guardtrellis.prepareDraft');
    await flush();
  };
  await mock.api.env.clipboard.writeText('the user\'s own clipboard');
  await prepare();
  const preview = mock.state.shownDocuments.at(-1);
  focus(preview);
  assert.equal(preview.getText(), source.text);
  assert.equal(context('guardtrellis.canCopy'), true, 'the checked copy can be copied');
  const version = source.version;
  // Gone: the preview's content, and the checked-copy action, even with the preview in focus;
  // the source and the user's clipboard are as they were.
  const cleared = async (message, sourceText = 'Fictional draft to send') => {
    const provider = mock.state.providers.get('guardtrellis-preview');
    assert.equal(await provider.provideTextDocumentContent(preview.uri), '', message);
    focus(preview);
    assert.equal(context('guardtrellis.canCopy'), false, message);
    await mock.api.commands.executeCommand('guardtrellis.copyDraft');
    assert.equal(await mock.api.env.clipboard.readText(), 'the user\'s own clipboard', message);
    assert.equal(source.getText(), sourceText, message);
  };
  return { mock, answers, source, version, prepare, cleared };
}

test('an incomplete check clears the checked draft and says why', async t => {
  const { mock, answers, source, version, prepare, cleared } = await draftSetup(t);
  answers.push(() => ({ action: 'error', findings: INCOMPLETE }));
  await prepare();
  await cleared('error');
  assert.equal(mock.state.shownDocuments.length, 1, 'no new checked draft');
  assert.equal(source.version, version);
  const error = mock.state.messages.filter(message => message.kind === 'error').at(-1);
  assert.equal(error.text, 'GuardTrellis could not complete the policy check (coverage_partial_fictional). No draft was prepared.');
});

test('a draft beside an incomplete check is refused, never shown', async t => {
  // An older binary that hands back text with an incomplete check: the reader refuses it.
  const { mock, answers, source, version, prepare, cleared } = await draftSetup(t);
  answers.push(request => ({ action: 'warn', findings: INCOMPLETE, text: request.text }));
  await prepare();
  await cleared('warn');
  assert.equal(mock.state.shownDocuments.length, 1, 'no new checked draft');
  assert.equal(source.version, version);
  assert.match(mock.state.messages.filter(message => message.kind === 'error').at(-1).text, /invalid response/);
});

test('an expired draft (its source changed) is cleared', async t => {
  const { mock, source, cleared } = await draftSetup(t);
  source.edit('Fictional draft, edited after the check');
  mock.events.change.fire({ document: source, contentChanges: [{ text: 'edited' }] });
  await flush();
  await cleared('expired', 'Fictional draft, edited after the check');
});

test('a discarded draft is cleared', async t => {
  const { mock, source, version, cleared } = await draftSetup(t);
  await mock.api.commands.executeCommand('guardtrellis.discardDraft');
  await cleared('discarded');
  assert.equal(source.version, version);
});

test('Check Setup names the bundled binary, its version and the stable path', async t => {
  const places = folders(t);
  binary(t, places);
  const mock = activate(t, places);
  await mock.api.commands.executeCommand('guardtrellis.checkSetup');
  const info = mock.state.messages.find(message => message.kind === 'information');
  assert.match(info.text, /GuardTrellis 0\.2\.1 \(the bundled binary\) checked a sample draft successfully/);
  assert.ok(info.text.includes(`Hooks use ${places.stable}.`));
});

for (const [count, expected] of [[1, '1 setup problem remains'], [2, '2 setup problems remain']]) {
  test(`Check Setup says "${expected}" after a successful sample`, async t => {
    const places = folders(t);
    const checks = Array.from({ length: count }, (_, index) => ({
      name: `hook ${index}`, ok: false, info: false, message: 'missing', fix: 'reinstall',
    }));
    binary(t, places, { doctor: { ok: false, checks } });
    const mock = activate(t, places);
    await mock.ready;
    await mock.api.commands.executeCommand('guardtrellis.checkSetup');
    const info = mock.state.messages.find(message => message.kind === 'information');
    assert.match(info.text, /checked a sample draft successfully/);
    assert.ok(info.text.endsWith(` ${expected}. Run GuardTrellis: Show Setup Report.`), info.text);
  });
}

test('without a binary: a persistent status, "not checked" on every file, and how to install', async t => {
  const places = folders(t, { bundled: false });
  const { spawn } = binary(t, places);
  const mock = activate(t, places);
  await mock.ready;
  assert.equal(mock.state.statusItems[0].text, '$(error) GuardTrellis: not checking');
  const document = createDocument({ uri: Uri.file('/work/project/unchecked.txt'), text: 'text' });
  mock.events.open.fire(document);
  await new Promise(resolve => setTimeout(resolve, 600));
  await flush();
  const [notice] = mock.state.diagnostics.get(document.uri.toString());
  assert.equal(notice.message, 'GuardTrellis did not check this file: the GuardTrellis binary is missing.');
  mock.state.replies.push('Open User Settings');
  await mock.api.commands.executeCommand('guardtrellis.checkSetup');
  await flush();
  const error = mock.state.messages.find(message => message.kind === 'error');
  assert.match(error.text, /could not find its binary/);
  assert.match(error.text, /built for your platform/);
  assert.deepEqual(error.rest, ['Open User Settings']);
  assert.ok(mock.state.executed.some(([id, query]) => id === 'workbench.action.openSettings' && query === 'guardtrellis.binaryPath'));
  assert.equal(mock.state.statusItems[0].text, '$(error) GuardTrellis: not checking', 'still shown after the toast');
  assert.equal(spawn.mock.callCount(), 0);
});

test('a workspace setting cannot choose the binary: only User Settings count', async t => {
  const places = folders(t, { bundled: false });
  binary(t, places);
  const { module: extension, mock } = load(t, 'extension');
  const { getConfiguration } = mock.api.workspace;
  mock.api.workspace.getConfiguration = section => ({
    ...getConfiguration(section),
    get: () => places.stable,
    inspect: name => ({ key: `${section}.${name}`, globalValue: undefined, workspaceValue: places.stable }),
  });
  const context = mock.context(places.extension);
  extension.activate(context);
  t.after(() => context.subscriptions.forEach(item => item.dispose()));
  await mock.api.commands.executeCommand('guardtrellis.checkSetup');
  await flush();
  assert.match(mock.state.messages.find(message => message.kind === 'error').text, /could not find its binary/);
});

const userPreview = target => `${target} would become:\n{\n  "version": 1\n}\n`;

test('Set Up GitHub Copilot Hooks: user scope, the stable binary, an explicit policy, a diff, then apply', async t => {
  const places = folders(t);
  const hooksFile = path.join(places.root, 'home', '.copilot', 'hooks', 'guardtrellis.json');
  fs.mkdirSync(path.dirname(hooksFile), { recursive: true });
  // A weaker policy planted in the current file is shown in the diff but never used.
  fs.writeFileSync(hooksFile, '{"version": 1, "hooks": {"preToolUse": [{"bash": "x hook copilot --policy audit"}]}}\n');
  const preview = userPreview(hooksFile);
  const { spawn } = binary(t, places, {
    hooks: [[0, preview], [0, preview], [0, 'updated\n'], [0, hooksFile + ': no change\n']],
  });
  const mock = activate(t, places);
  await mock.ready;
  mock.state.replies.push('Apply');
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  const runs = spawn.mock.calls.filter(call => ['install', 'uninstall'].includes(call.arguments[1][0]));
  assert.deepEqual(runs.map(call => call.arguments[1]), [
    ['install', 'copilot', '--scope', 'user', '--policy', 'agent-default', '--dry-run'],
    ['install', 'copilot', '--scope', 'user', '--policy', 'agent-default', '--dry-run'],
    ['install', 'copilot', '--scope', 'user', '--policy', 'agent-default'],
  ]);
  for (const call of runs) {
    assert.equal(call.arguments[0], places.stable, 'hooks are written by the stable binary');
    assert.equal(call.arguments[2].shell, false);
  }
  const diff = mock.state.executed.find(([id]) => id === 'vscode.diff');
  assert.ok(diff, 'the change is shown as a diff');
  const confirm = mock.state.messages.find(message => message.kind === 'warning');
  assert.equal(confirm.rest[0].modal, true);
  assert.match(confirm.rest[0].detail, /do not check prompts/);
  assert.match(confirm.rest[0].detail, /Copilot CLI/);
  assert.match(confirm.rest[0].detail, /cloud agent/);
  assert.match(confirm.rest[0].detail, /VS Code agent mode/);
  assert.ok(confirm.rest[0].detail.includes(places.stable));
  assert.match(mock.state.messages.at(-1).text, /set up GitHub Copilot hooks/);

  // A second setup should check state and stop before prompting or writing again.
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  const repeated = spawn.mock.calls.filter(call => call.arguments[1][0] === 'install').slice(runs.length);
  assert.deepEqual(repeated.map(call => call.arguments[1]), [runs[0].arguments[1]]);
  const calls = spawn.mock.calls;
  const between = calls.slice(calls.indexOf(runs.at(-1)) + 1, calls.indexOf(repeated[0]));
  assert.ok(between.some(call => call.arguments[1][0] === 'doctor'),
    'refresh the stable binary and setup status before planning the next change');
  assert.equal(mock.state.executed.filter(([id]) => id === 'vscode.diff').length, 1);
  assert.equal(mock.state.messages.filter(message => message.kind === 'warning').length, 1);
  assert.match(mock.state.messages.at(-1).text, /already set up/);
});

test('disposing setup unblocks a second command while the post-write doctor is stuck', async t => {
  const places = folders(t);
  const preview = userPreview(path.join(places.root, 'home', '.copilot', 'hooks', 'guardtrellis.json'));
  const { spawn } = binary(t, places, { hooks: [[0, preview], [0, preview], [0, 'updated\n']] });
  const mock = activate(t, places);
  await mock.ready;

  // Stall only the refresh after Apply. It deliberately ignores cancellation so the
  // second command has to observe its own abort signal to finish.
  const setup = require(path.join(ARM, 'out', 'setup.js'));
  const started = Promise.withResolvers();
  t.mock.method(setup, 'runDoctor', () => {
    started.resolve();
    return new Promise(() => {});
  });
  mock.state.replies.push('Apply');
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  await started.promise;
  const before = spawn.mock.callCount();
  assert.equal(commandsOf(spawn).filter(([, args]) => args[0] === 'install').length, 3);

  let finished = false;
  const pending = mock.api.commands.executeCommand('guardtrellis.setupCopilot').then(() => { finished = true; });
  await flush();
  assert.equal(finished, false, 'the second setup must wait for the refresh');
  mock.dispose();
  await flush();
  assert.equal(finished, true, 'disposal must release the waiter even without a doctor result');
  await pending;
  assert.equal(spawn.mock.callCount(), before, 'no extra dry run or write');
  assert.equal(mock.state.messages.filter(message => message.kind === 'warning').length, 1);
  assert.equal(mock.state.messages.some(message => message.kind === 'error'), false);
});

test('the hooks policy comes from the user setting, always passed explicitly', async t => {
  const places = folders(t);
  const preview = userPreview(path.join(places.root, 'home', '.copilot', 'hooks', 'guardtrellis.json'));
  const { spawn } = binary(t, places, { hooks: [[0, preview]] });
  const mock = activate(t, places);
  await mock.ready;
  mock.state.settings['guardtrellis.hooks.policy'] = 'secrets';
  mock.state.replies.push(undefined);
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  const install = spawn.mock.calls.find(call => call.arguments[1][0] === 'install');
  assert.deepEqual(install.arguments[1], ['install', 'copilot', '--scope', 'user', '--policy', 'secrets', '--dry-run']);
});

test('declining changes nothing', async t => {
  const places = folders(t);
  const preview = userPreview(path.join(places.root, 'home', '.copilot', 'hooks', 'guardtrellis.json'));
  const { spawn } = binary(t, places, { hooks: [[0, preview]] });
  const mock = activate(t, places);
  await mock.ready;
  mock.state.replies.push(undefined);
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  const installs = spawn.mock.calls.filter(call => call.arguments[1][0] === 'install');
  assert.equal(installs.length, 1);
  assert.ok(installs[0].arguments[1].includes('--dry-run'));
});

test('hooks are never written when the binary could not be placed at the stable path', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places, { placeFails: true });
  const mock = activate(t, places);
  await mock.ready;
  await mock.api.commands.executeCommand('guardtrellis.setupCopilot');
  assert.equal(spawn.mock.calls.filter(call => call.arguments[1][0] === 'install').length, 0);
  const error = mock.state.messages.find(message => message.kind === 'error');
  assert.match(error.text, /not at the stable path hooks use \(guardtrellis self-install: fictional refusal\)/);
  assert.equal(mock.state.statusItems[0].text, '$(warning) GuardTrellis: 1 setup problem');
});

test('shared project hooks: an explicit opt-in, the repository root only, portable, inside the folder', async t => {
  const places = folders(t);
  const shared = path.join(places.project, '.github', 'hooks', 'guardtrellis.json');
  const preview = userPreview(shared);
  const { spawn } = binary(t, places, { hooks: [[0, preview], [0, preview], [0, 'updated\n']] });
  const mock = activate(t, places);
  await mock.ready;
  mock.state.replies.push('Continue', 'Apply');
  await mock.api.commands.executeCommand('guardtrellis.setupCopilotProject');
  const [warning, confirm] = mock.state.messages.filter(message => message.kind === 'warning');
  assert.match(warning.rest[0].detail, /needs GuardTrellis installed at its default location/);
  assert.match(confirm.rest[0].detail, /names no user or machine path/);
  assert.match(confirm.rest[0].detail, /Copilot CLI/);
  assert.match(confirm.rest[0].detail, /cloud agent/);
  assert.match(confirm.rest[0].detail, /VS Code agent mode/);
  const runs = spawn.mock.calls.filter(call => call.arguments[1][0] === 'install');
  assert.deepEqual(runs.at(-1).arguments[1], ['install', 'copilot', '--scope', 'project', '--policy', 'agent-default', '--portable']);
  assert.equal(runs.at(-1).arguments[2].cwd, places.project);
});

test('shared project hooks are refused outside the picked folder or without .git', async t => {
  const places = folders(t);
  const outside = path.join(places.root, '.github', 'hooks', 'guardtrellis.json');
  const { spawn } = binary(t, places, { hooks: [[0, userPreview(outside)]] });
  const mock = activate(t, places);
  await mock.ready;
  mock.state.replies.push('Continue');
  await mock.api.commands.executeCommand('guardtrellis.setupCopilotProject');
  assert.match(mock.state.messages.at(-1).text, /not inside project/);
  assert.equal(spawn.mock.calls.filter(call => call.arguments[1][0] === 'install').length, 1, 'the dry run only');

  const bare = folders(t, { git: false });
  const second = binary(t, bare);
  const other = activate(t, bare);
  await other.ready;
  other.state.replies.push('Continue');
  await other.api.commands.executeCommand('guardtrellis.setupCopilotProject');
  assert.match(other.state.messages.at(-1).text, /root folder \(the one holding \.git\)/);
  assert.equal(second.spawn.mock.calls.filter(call => call.arguments[1][0] === 'install').length, 0);
});

test('declining the shared-hooks warning runs nothing', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places);
  const mock = activate(t, places);
  await mock.ready;
  mock.state.replies.push(undefined);
  await mock.api.commands.executeCommand('guardtrellis.setupCopilotProject');
  assert.equal(spawn.mock.calls.filter(call => call.arguments[1][0] === 'install').length, 0);
});

test('Remove Hooks runs uninstall through the binary after a dry run and a confirmation', async t => {
  const places = folders(t);
  const file = path.join(places.root, 'home', '.copilot', 'hooks', 'guardtrellis.json');
  const preview = `${file}: would be removed (GuardTrellis created it)\n`;
  const { spawn } = binary(t, places, { hooks: [[0, preview], [0, preview], [0, `removed ${file}\n`]] });
  const mock = activate(t, places);
  await mock.ready;
  mock.state.replies.push({ scope: 'user' }, 'Remove');
  await mock.api.commands.executeCommand('guardtrellis.removeHooks');
  const runs = spawn.mock.calls.filter(call => call.arguments[1][0] === 'uninstall').map(call => call.arguments[1]);
  assert.deepEqual(runs, [
    ['uninstall', 'copilot', '--scope', 'user', '--dry-run'],
    ['uninstall', 'copilot', '--scope', 'user', '--dry-run'],
    ['uninstall', 'copilot', '--scope', 'user'],
  ]);
  assert.match(mock.state.messages.at(-1).text, /removed GitHub Copilot hooks/);
});

test('hooks commands need a trusted local window', async t => {
  const places = folders(t);
  const { spawn } = binary(t, places);
  const mock = activate(t, places);
  await mock.ready;
  const before = spawn.mock.callCount();
  mock.api.workspace.isTrusted = false;
  for (const command of ['guardtrellis.setupCopilot', 'guardtrellis.setupCopilotProject', 'guardtrellis.removeHooks']) {
    await mock.api.commands.executeCommand(command);
    assert.match(mock.state.messages.at(-1).text, /trusted workspace/);
  }
  assert.equal(spawn.mock.callCount(), before);
});

test('Show Setup Report opens the doctor report', async t => {
  const places = folders(t);
  binary(t, places);
  const mock = activate(t, places);
  await mock.ready;
  await mock.api.commands.executeCommand('guardtrellis.showSetupReport');
  const shown = mock.state.shownDocuments.at(-1);
  assert.match(shown.text, /No problems found/);
  assert.ok(shown.text.includes(`stable binary at ${places.stable}`));
  assert.match(shown.text, /guardtrellis doctor:/);
});
