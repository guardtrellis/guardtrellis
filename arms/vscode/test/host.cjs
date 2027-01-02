const assert = require('node:assert/strict');
const { setTimeout: delay } = require('node:timers/promises');
const vscode = require('vscode');
const manifest = require('../package.json');
const { githubToken, privateKey } = require('./fixtures/secrets.cjs');

const extensionId = process.env.GUARDTRELLIS_TEST_EXTENSION_ID || `${manifest.publisher}.${manifest.name}`;
const settings = 'guardtrellis';
const previewScheme = 'guardtrellis-preview';
const prepare = 'guardtrellis.prepareDraft';
const copy = 'guardtrellis.copyDraft';
const discard = 'guardtrellis.discardDraft';
const checkSetup = 'guardtrellis.checkSetup';
const checkWithPolicy = 'guardtrellis.checkWithPolicy';
const checkActiveFile = 'guardtrellis.checkActiveFile';
const showFindings = 'guardtrellis.showFindings';

async function openSource(text) {
  const document = await vscode.workspace.openTextDocument({ language: 'plaintext', content: text });
  return vscode.window.showTextDocument(document, { preview: false });
}

function select(editor, start = 0, end = editor.document.getText().length) {
  editor.selection = new vscode.Selection(editor.document.positionAt(start), editor.document.positionAt(end));
}

function preview() {
  const editor = vscode.window.activeTextEditor;
  assert.equal(editor?.document.uri.scheme, previewScheme, 'Expected the GuardTrellis review editor to be active');
  return editor;
}

function hasPreviewTab() {
  return vscode.window.tabGroups.all.flatMap(group => group.tabs).some(tab =>
    tab.input instanceof vscode.TabInputText && tab.input.uri.scheme === previewScheme,
  );
}

function assertNoPreviewTabs() {
  assert.equal(hasPreviewTab(), false, 'An old GuardTrellis review tab remains open');
}

async function assertPreviewEmpty(uri) {
  const document = await vscode.workspace.openTextDocument(uri);
  for (let attempt = 0; attempt < 80 && document.getText() !== ''; attempt++) {
    await delay(25);
  }
  assert.equal(document.getText(), '');
}

async function chooseInCommand(command, choices) {
  const waiting = vscode.commands.executeCommand(command);
  for (const choice of choices) {
    await delay(250);
    if (typeof choice === 'number') {
      for (let index = 0; index < choice; index++) {
        await vscode.commands.executeCommand('workbench.action.quickOpenSelectNext');
      }
    } else if (choice === 'paste') {
      // Paste into the focused input box, not the underlying text editor.
      await vscode.commands.executeCommand('editor.action.clipboardPasteAction');
    }
    await vscode.commands.executeCommand(choice === 'cancel'
      ? 'workbench.action.closeQuickOpen'
      : 'workbench.action.acceptSelectedQuickOpenItem');
  }
  const timeout = new AbortController();
  try {
    await Promise.race([
      waiting,
      delay(15_000, undefined, { signal: timeout.signal }).then(() => {
        throw new Error(`Expected the quick picks for ${command} to complete`);
      }),
    ]);
  } finally {
    timeout.abort();
    await vscode.commands.executeCommand('workbench.action.closeQuickOpen');
  }
}

async function waitFor(condition, what, attempts = 200) {
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (condition()) {
      return;
    }
    await delay(50);
  }
  assert.fail(`Timed out waiting for ${what}`);
}

function guardTrellisDiagnostics(uri) {
  return vscode.languages.getDiagnostics(uri).filter(diagnostic => diagnostic.source === 'GuardTrellis');
}

// Exercise the case where an older SDK is still installed while the editor has updated.
async function checkLegacyBinary(configuration, binary, clipboardSentinel) {
  const legacy = process.env.GUARDTRELLIS_TEST_LEGACY_BINARY;
  if (!legacy) return;
  const token = githubToken();
  const source = await openSource(token);
  const diagnostics = () => guardTrellisDiagnostics(source.document.uri);
  const detected = () => diagnostics().some(d => d.severity === vscode.DiagnosticSeverity.Warning);
  await waitFor(detected, 'a positive control before changing binaries');
  const previous = configuration.inspect('binaryPath')?.globalValue;
  try {
    await configuration.update('binaryPath', legacy, vscode.ConfigurationTarget.Global);
    await vscode.commands.executeCommand(checkSetup);
    select(source);
    await vscode.commands.executeCommand(prepare);
    if (binary) {
      await waitFor(() => diagnostics().some(d => d.code === 'not-checked' && /protocol 1/.test(d.message)),
        'an explicit protocol mismatch on the unchecked file');
      assert.equal(detected(), false, 'a stale finding must not stand in for a current check');
      assertNoPreviewTabs();
      await vscode.commands.executeCommand(copy);
    } else {
      // The platform VSIX carries its own verified binary and ignores configured paths.
      assert.equal(preview().document.getText(), '[SECRET]');
      await vscode.commands.executeCommand(discard);
    }
    assert.equal(source.document.getText(), token);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
  } finally {
    await configuration.update('binaryPath', previous, vscode.ConfigurationTarget.Global);
  }
  await vscode.commands.executeCommand(checkSetup);
  await waitFor(() => detected() && !diagnostics().some(d => d.code === 'not-checked'),
    'automatic checks after restoring the matching binary');
  select(await vscode.window.showTextDocument(source.document));
  await vscode.commands.executeCommand(prepare);
  assert.equal(preview().document.getText(), '[SECRET]');
  await vscode.commands.executeCommand(discard);
  process.stdout.write(binary
    ? 'PASS an incompatible CLI pauses checks, withholds output and recovers after restoring the matching CLI\n'
    : 'PASS the installed VSIX keeps checking with its bundled binary despite an older configured CLI\n');
}

async function checkDraftLimits(clipboardSentinel) {
  // The same review path must count Unicode code points, not UTF-16 units.
  for (const [length, unit] of [[99_999, 'x'], [100_000, '🧪']]) {
    const text = unit.repeat(length);
    const source = await openSource(text);
    select(source);
    await vscode.commands.executeCommand(prepare);
    assert.ok(preview().document.getText() === text, 'the entire in-limit draft must survive');
    await vscode.commands.executeCommand(discard);
    assert.ok(source.document.getText() === text);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
  }
  const over = '🧪'.repeat(100_000) + 'x';
  assert.equal(Buffer.byteLength(over, 'utf8'), 400_001);
  const source = await openSource(over);
  select(source);
  await vscode.commands.executeCommand(prepare);
  assertNoPreviewTabs();
  assert.ok(source.document.getText() === over);
  assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
  process.stdout.write('PASS draft sizes through 100,000 characters and 400,000 UTF-8 bytes, and one past both limits\n');
}

async function checkSavedEdits(configuration, workspace, large) {
  const uri = vscode.Uri.joinPath(workspace.uri, 'guardtrellis-checks.txt');
  const email = 'mira@example.org';
  const token = githubToken();
  const policy = 'autoCheck.policy';
  const original = configuration.inspect(policy)?.globalValue;
  const diagnostics = () => guardTrellisDiagnostics(uri);
  const hasFindingAt = offset => diagnostics().some(d =>
    d.code !== 'not-checked' && d.range.start.line === 0 && d.range.start.character === offset,
  );
  await vscode.workspace.fs.writeFile(uri, Buffer.from(email + ' ' + token));
  const document = await vscode.workspace.openTextDocument(uri);
  const replace = async (editor, text) => {
    const range = new vscode.Range(document.positionAt(0), document.positionAt(document.getText().length));
    assert.equal(await editor.edit(edit => edit.replace(range, text)), true);
  };
  try {
    // A positive control in the same file distinguishes a quiet policy from a missing scan.
    const editor = await vscode.window.showTextDocument(document, { preview: false });
    assert.equal(configuration.get(policy), 'secrets');
    await waitFor(() => hasFindingAt(email.length + 1), 'a credential under the default policy');
    assert.equal(hasFindingAt(0), false, 'personal data is opt-in');
    await configuration.update(policy, 'privacy', vscode.ConfigurationTarget.Global);
    await waitFor(() => hasFindingAt(0) && hasFindingAt(email.length + 1), 'both privacy findings');
    await replace(editor, 'old ' + token);
    const prefix = '🧪 New owner: ';
    await replace(editor, prefix + email);
    assert.equal(await document.save(), true);
    await vscode.window.showTextDocument(large);
    await waitFor(() => guardTrellisDiagnostics(large.uri).some(d =>
      d.code === 'not-checked' && d.message.includes('characters'),
    ), 'an explanation for skipping an oversized file');
    await waitFor(() => diagnostics().length === 1 && hasFindingAt(prefix.length), 'the saved edit in the background');
    assert.equal(diagnostics()[0].message.includes(email), false);
    await replace(await vscode.window.showTextDocument(document), 'New owner: removed');
    assert.equal(await document.save(), true);
    await waitFor(() => diagnostics().length === 0, 'saved correction to clear the finding');
    process.stdout.write('PASS automatic policy, rapid edits, save, background findings and file size notice\n');
  } finally {
    await configuration.update(policy, original, vscode.ConfigurationTarget.Global);
  }
}

async function run() {
  const extension = vscode.extensions.getExtension(extensionId);
  if (process.env.GUARDTRELLIS_TEST_RESTRICTED === '1') {
    assert.equal(vscode.workspace.workspaceFolders?.length, 1, 'Expected the disposable test folder');
    assert.equal(vscode.workspace.isTrusted, false, 'Restricted Mode test requires an untrusted workspace');
    assert.equal(extension?.isActive ?? false, false);
    assert.equal((await vscode.commands.getCommands(true)).includes(prepare), false);
    process.stdout.write('PASS Restricted Mode leaves GuardTrellis commands inactive\n');
    return;
  }

  assert.ok(extension, `Extension ${extensionId} is installed`);
  assert.equal(vscode.workspace.isTrusted, true);
  // Empty when the installed VSIX carries its own binary; otherwise the binary to configure.
  const binary = process.env.GUARDTRELLIS_TEST_BINARY || '';
  const configuration = vscode.workspace.getConfiguration(settings);
  const originalPath = configuration.inspect('binaryPath')?.globalValue;
  const originalJsonSchema = configuration.inspect('jsonSchema')?.globalValue;
  const originalToolName = configuration.inspect('toolName')?.globalValue;
  const originalToolSchema = configuration.inspect('toolSchema')?.globalValue;
  const originalClipboard = await vscode.env.clipboard.readText();
  const clipboardSentinel = 'GuardTrellis host test clipboard sentinel';

  try {
    if (binary) {
      await configuration.update('binaryPath', binary, vscode.ConfigurationTarget.Global);
    }
    await vscode.env.clipboard.writeText(clipboardSentinel);

    // The synthetic source has an unselected prefix that must not be sent: Privacy (the
    // default) would mask the address in it, so an unchanged review of exactly the selection
    // shows that only the selection was checked.
    const prefix = 'Unselected line: mira@example.org\n';
    const selected = 'Mira wrote this draft.\nSecond line: café 🧪';
    const source = await openSource(prefix + selected);
    select(source, prefix.length);
    await vscode.commands.executeCommand(prepare);
    assert.equal(extension.isActive, true, 'The contributed prepare command activated the extension');
    const review = preview();
    assert.equal(review.document.getText(), selected);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    assert.equal(source.document.getText(), prefix + selected);
    await vscode.commands.executeCommand('type', { text: 'Unexpected edit' });
    assert.equal(review.document.getText(), selected);
    await vscode.commands.executeCommand(copy);
    assert.equal(await vscode.env.clipboard.readText(), selected);
    await vscode.commands.executeCommand(discard);
    assertNoPreviewTabs();
    await assertPreviewEmpty(review.document.uri);
    process.stdout.write('PASS only the selected text is checked, read-only review, explicit copy and discard\n');

    await vscode.env.clipboard.writeText(clipboardSentinel);
    const cleanText = 'A plain draft with no supported patterns.';
    const clean = await openSource(cleanText);
    select(clean);
    await vscode.commands.executeCommand(prepare);
    const cleanReview = preview();
    assert.equal(cleanReview.document.getText(), cleanText);
    await vscode.commands.executeCommand('workbench.action.closeActiveEditor');
    assertNoPreviewTabs();
    await vscode.commands.executeCommand(copy);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    await assertPreviewEmpty(cleanReview.document.uri);
    process.stdout.write('PASS clean draft review and closing the preview disables copy\n');

    const toEdit = await openSource('Source changes invalidate its checked draft.');
    select(toEdit);
    await vscode.commands.executeCommand(prepare);
    const toInvalidate = preview().document.uri;
    const editingSource = await vscode.window.showTextDocument(toEdit.document);
    assert.equal(await editingSource.edit(builder => builder.insert(new vscode.Position(0, 0), 'Updated: ')), true);
    for (let attempt = 0; attempt < 80 && hasPreviewTab(); attempt++) {
      await delay(25);
    }
    assertNoPreviewTabs();
    await assertPreviewEmpty(toInvalidate);
    process.stdout.write('PASS editing the source clears its previous checked draft\n');

    // A draft is judged like tool output: a supported secret is masked before it leaves the
    // editor, and nothing reaches the clipboard until Copy.
    const syntheticSecret = privateKey();
    const secretSource = await openSource(syntheticSecret);
    select(secretSource);
    await vscode.commands.executeCommand(prepare);
    const maskedReview = preview();
    assert.equal(maskedReview.document.getText(), '[SECRET]');
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    await vscode.commands.executeCommand(discard);
    assertNoPreviewTabs();
    process.stdout.write('PASS a supported secret in a draft is masked and the clipboard is untouched\n');

    // A draft is judged like tool output: Privacy masks personal details before it leaves the
    // editor.
    const personal = await openSource('Email mira@example.org or call +12025550123.');
    select(personal);
    await vscode.commands.executeCommand(prepare);
    assert.equal(preview().document.getText(), 'Email [PII] or call [PII].');
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    await vscode.commands.executeCommand(discard);
    process.stdout.write('PASS personal details in a draft are masked under Privacy\n');

    const cleanAgain = await vscode.window.showTextDocument(clean.document);
    select(cleanAgain, 0, 0);
    await vscode.commands.executeCommand(prepare);
    assertNoPreviewTabs();
    const start = new vscode.Position(0, 0);
    const next = new vscode.Position(0, 2);
    cleanAgain.selections = [new vscode.Selection(start, next), new vscode.Selection(next.translate(0, 1), next.translate(0, 3))];
    await vscode.commands.executeCommand(prepare);
    assertNoPreviewTabs();

    select(cleanAgain);
    await vscode.commands.executeCommand(prepare);
    const previous = preview().document.uri;
    assert.equal(preview().document.getText(), cleanText);
    const secretAgain = await vscode.window.showTextDocument(secretSource.document);
    await vscode.commands.executeCommand(copy);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    select(secretAgain);
    await vscode.commands.executeCommand(prepare);
    assert.equal(preview().document.getText(), '[SECRET]');
    await assertPreviewEmpty(previous);
    await vscode.commands.executeCommand(discard);
    process.stdout.write('PASS invalid selections are ignored and a new check discards the previous draft\n');

    await checkDraftLimits(clipboardSentinel);
    // An incomplete check (here text past the protocol's limits) prepares no draft and clears
    // the one shown before; the source and the clipboard stay as they were.
    select(await vscode.window.showTextDocument(clean.document));
    await vscode.commands.executeCommand(prepare);
    const shownBefore = preview().document.uri;
    const tooLong = await openSource('x'.repeat(100_001));
    select(tooLong);
    await vscode.commands.executeCommand(prepare);
    assertNoPreviewTabs();
    await assertPreviewEmpty(shownBefore);
    assert.equal(tooLong.document.getText(), 'x'.repeat(100_001));
    await vscode.commands.executeCommand(copy);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    process.stdout.write('PASS an incomplete check clears the checked draft and keeps the source and clipboard\n');

    // Installed-app acceptance (docs/acceptance/installed-apps.md). A complete check shows the
    // checked draft, and Copy puts exactly that draft on the clipboard, never the source.
    const checkedSource = 'Ship it. Contact mira@example.org.';
    const checkedDraft = 'Ship it. Contact [PII].';
    const complete = await openSource(checkedSource);
    select(complete);
    await vscode.commands.executeCommand(prepare);
    assert.equal(preview().document.getText(), checkedDraft);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    await vscode.commands.executeCommand(copy);
    assert.equal(await vscode.env.clipboard.readText(), checkedDraft);
    assert.equal(complete.document.getText(), checkedSource);
    await vscode.env.clipboard.writeText(clipboardSentinel);
    process.stdout.write('PASS a complete check shows the checked draft and Copy puts exactly it on the clipboard\n');

    // An incomplete check shows no draft text and leaves nothing to copy, even with the old
    // review focused again; the source and the clipboard stay as they were.
    const incomplete = {
      // One past the protocol's 256 findings (finding_limit_exceeded).
      'past the finding cap': Array.from({ length: 257 }, (_, index) => `p${index}@example.org`).join(' '),
      // More encoded runs than the encoded pass decodes (coverage_partial_encoded).
      'partial coverage': Array.from({ length: 261 }, (_, index) =>
        `note: ${Buffer.from(`release notes ${String(index).padStart(12, 'q')}`).toString('base64')}`).join('\n'),
    };
    for (const [why, text] of Object.entries(incomplete)) {
      select(await vscode.window.showTextDocument(complete.document));
      await vscode.commands.executeCommand(prepare);
      const shown = preview().document.uri;
      const source = await openSource(text);
      select(source);
      await vscode.commands.executeCommand(prepare);
      assertNoPreviewTabs();
      await assertPreviewEmpty(shown);
      await vscode.window.showTextDocument(shown);
      assert.equal(preview().document.getText(), '', why);
      await vscode.commands.executeCommand(copy);
      assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel, why);
      assert.equal(source.document.getText(), text, why);
      await vscode.commands.executeCommand('workbench.action.closeActiveEditor');
      assertNoPreviewTabs();
      process.stdout.write(`PASS an incomplete check (${why}) shows no draft text, has nothing to copy, keeps source and clipboard\n`);
    }

    if (binary) {
      // Only without a bundled binary does the configured path matter.
      await configuration.update('binaryPath', 'relative-path-is-invalid', vscode.ConfigurationTarget.Global);
      const withInvalidBinary = await vscode.window.showTextDocument(clean.document);
      select(withInvalidBinary);
      await vscode.commands.executeCommand(prepare);
      assertNoPreviewTabs();
      await vscode.commands.executeCommand(copy);
      assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
      await configuration.update('binaryPath', binary, vscode.ConfigurationTarget.Global);
      process.stdout.write('PASS invalid binary path withholds output\n');
    }
    await vscode.commands.executeCommand(checkSetup);
    assertNoPreviewTabs();
    process.stdout.write('PASS setup check opens no preview\n');
    await checkLegacyBinary(configuration, binary, clipboardSentinel);

    // Automatic checks: a credential in an open editor shows up in the Problems panel by
    // finding code, never by value, and goes away when the text is fixed.
    const token = githubToken();
    const watched = await openSource(`🧪 const token = "${token}";\n`);
    await waitFor(() => guardTrellisDiagnostics(watched.document.uri).length > 0, 'an automatic-check diagnostic');
    const reported = guardTrellisDiagnostics(watched.document.uri);
    for (const diagnostic of reported) {
      assert.equal(diagnostic.message.includes(token), false, 'A diagnostic must not echo the value');
      assert.match(String(diagnostic.code), /^[a-z][a-z0-9_]*$/);
    }
    const tokenStart = watched.document.getText().indexOf(token);
    const located = reported.find(diagnostic => diagnostic.severity === vscode.DiagnosticSeverity.Warning);
    assert.ok(located, 'The credential is reported as a warning');
    // At the value's start, zero width: actions on a diagnostic's range never pick the value up.
    assert.deepEqual([located.range.start.character, located.range.end.character], [tokenStart, tokenStart]);
    assert.equal(await watched.edit(builder => builder.replace(
      new vscode.Range(watched.document.positionAt(tokenStart), watched.document.positionAt(tokenStart + token.length)),
      'redacted',
    )), true);
    await waitFor(() => guardTrellisDiagnostics(watched.document.uri).length === 0, 'the diagnostic to clear');
    process.stdout.write('PASS automatic checks report a credential by code in the Problems panel and clear when fixed\n');

    const sourcePrefix = 'Owner: ';
    const email = 'mira@example.org';
    const filtered = await openSource(`${sourcePrefix}${email}`);
    select(filtered, sourcePrefix.length);
    // Retrieval stage (the second item), Privacy: retrieved text is a file's content, where
    // Privacy blocks personal details.
    await chooseInCommand(checkWithPolicy, [2, 'accept', 'accept']);
    assertNoPreviewTabs();
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    await chooseInCommand(showFindings, ['accept']);
    const navigation = vscode.window.activeTextEditor;
    assert.equal(navigation?.document, filtered.document);
    assert.equal(navigation.selection.isEmpty, true, 'Finding navigation should not select the matched value');
    assert.equal(navigation.selection.start.character, sourcePrefix.length);
    await vscode.commands.executeCommand(discard);
    assertNoPreviewTabs();
    process.stdout.write('PASS stage and Privacy policy pickers, a blocked retrieved selection, and safe finding navigation\n');

    const workspace = vscode.workspace.workspaceFolders?.[0];
    assert.ok(workspace, 'The Extension Host workspace fixture must be available');
    await checkSavedEdits(configuration, workspace, tooLong.document);
    const activeFileUri = vscode.Uri.joinPath(workspace.uri, 'guardtrellis-active.txt');
    const savedText = 'Saved line.';
    await vscode.workspace.fs.writeFile(activeFileUri, Buffer.from(savedText));
    const activeFile = await vscode.window.showTextDocument(activeFileUri);
    // VS Code converts inserted newlines to the document's EOL (CRLF by default on Windows).
    const eol = activeFile.document.eol === vscode.EndOfLine.CRLF ? '\r\n' : '\n';
    const unsavedText = `${savedText}${eol}Unsaved: ${email}`;
    assert.equal(await activeFile.edit(builder => builder.insert(new vscode.Position(0, savedText.length), `\nUnsaved: ${email}`)), true);
    select(activeFile, 0, savedText.length);
    await chooseInCommand(checkActiveFile, ['cancel']);
    assertNoPreviewTabs();
    // Input stage and Privacy: the review holds the unsaved buffer, its address masked.
    await chooseInCommand(checkActiveFile, ['accept', 'accept', 'accept', 'accept']);
    assert.equal(preview().document.getText(), `${savedText}${eol}Unsaved: [PII]`);
    assert.equal(activeFile.document.getText(), unsavedText);
    assert.equal(Buffer.from(await vscode.workspace.fs.readFile(activeFileUri)).toString(), savedText);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    process.stdout.write('PASS active-file confirmation, cancel, unsaved buffer coverage, and unchanged source file\n');
    await vscode.commands.executeCommand(discard);

    const schema = {
      type: 'object', properties: { status: { type: 'string' } }, required: ['status'], additionalProperties: false,
    };
    // Check an actual profile selection, independently of the automatic policy.
    const policyText = `${email} ${token}`;
    select(await openSource(policyText));
    await chooseInCommand(checkWithPolicy, ['accept', 1, 'accept']);
    assert.equal(preview().document.getText(), `${email} [SECRET]`);
    await vscode.commands.executeCommand(discard);
    process.stdout.write('PASS Secrets masks a credential while retaining personal data in the draft\n');

    await configuration.update('jsonSchema', schema, vscode.ConfigurationTarget.Global);
    const compliantJson = '{"status":"ready"}';
    select(await openSource(compliantJson));
    // Output stage, JSON Validation profile, no optional checks.
    await chooseInCommand(checkWithPolicy, [1, 3, 'accept']);
    assert.equal(preview().document.getText(), compliantJson);
    await vscode.commands.executeCommand(discard);
    for (const rejected of ['{"status":7}', '{"status":']) {
      select(await openSource(rejected));
      await chooseInCommand(checkWithPolicy, [1, 3, 'accept']);
      assertNoPreviewTabs();
      assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    }
    process.stdout.write('PASS JSON validation accepts matching schema and withholds invalid JSON and mismatches\n');

    await configuration.update('toolName', 'status_check', vscode.ConfigurationTarget.Global);
    await configuration.update('toolSchema', schema, vscode.ConfigurationTarget.Global);
    select(await openSource(compliantJson));
    // Tool stage, Tool Validation profile, prefilled proposed name, no optional checks.
    await chooseInCommand(checkWithPolicy, [3, 4, 'accept', 'accept']);
    assert.equal(preview().document.getText(), compliantJson);
    await vscode.commands.executeCommand(discard);
    // The clipboard sentinel supplies a different proposed name while the arguments stay valid.
    for (const [args, name] of [['{"status":7}', 'accept'], [compliantJson, 'paste']]) {
      const input = await openSource(args);
      select(input);
      await chooseInCommand(checkWithPolicy, [3, 4, name, 'accept']);
      assert.equal(input.document.getText(), args);
      assert.equal(hasPreviewTab(), false, name === 'paste' ? 'unexpected tool name' : 'invalid arguments');
      assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    }
    process.stdout.write('PASS Tool Validation requires both the configured tool name and valid arguments\n');

    const auditText = 'Review\u200b this draft.';
    select(await openSource(auditText));
    // Input stage, Audit policy, no optional checks.
    await chooseInCommand(checkWithPolicy, ['accept', 2, 'accept']);
    assert.equal(preview().document.getText(), auditText);
    assert.equal(await vscode.env.clipboard.readText(), clipboardSentinel);
    await chooseInCommand(showFindings, ['accept']);
    assert.equal(vscode.window.activeTextEditor?.selection.start.character, 'Review'.length);
    process.stdout.write('PASS Audit warning retains the draft and offers a finding without copying\n');
  } finally {
    if (extension.isActive) {
      await vscode.commands.executeCommand(discard);
    }
    await configuration.update('binaryPath', originalPath, vscode.ConfigurationTarget.Global);
    await configuration.update('jsonSchema', originalJsonSchema, vscode.ConfigurationTarget.Global);
    await configuration.update('toolName', originalToolName, vscode.ConfigurationTarget.Global);
    await configuration.update('toolSchema', originalToolSchema, vscode.ConfigurationTarget.Global);
    await vscode.env.clipboard.writeText(originalClipboard);
  }
}

module.exports = { run };
