import { randomUUID } from 'node:crypto';
import { realpath } from 'node:fs/promises';
import { dirname, isAbsolute, relative, sep } from 'node:path';
import * as vscode from 'vscode';
import { checkPolicy, type PolicyRequest, type PolicyResult } from './policy';
import { CheckError } from './runtime';

const previewScheme = 'guardtrellis-preview';
const setupFixture = 'GuardTrellis setup check.';
const runtimeErrorMessages: Record<string, string> = {
  'invalid-runtime-path': 'Set guardtrellis.pythonPath to the absolute path of a trusted Python environment outside this workspace.',
  'runtime-unavailable': 'The configured GuardTrellis Python environment could not be started. Check the path and installed SDK.',
  'incompatible-runtime': 'The configured Python environment has an incompatible GuardTrellis SDK. See the extension setup instructions.',
  'invalid-input': 'The selected text could not be processed as valid UTF-8.',
  'input-too-large': 'The selected text exceeds the GuardTrellis input limit. Select a smaller draft.',
  timeout: 'The GuardTrellis check timed out. Try again with a smaller draft or check the Python setup.',
  'invalid-response': 'The GuardTrellis runtime returned an invalid response. Check the Python setup.',
  'runtime-failure': 'The GuardTrellis runtime could not complete the check. Run GuardTrellis: Check Setup.',
  'invalid-policy-configuration': 'The selected policy settings are invalid. Check the GuardTrellis User Settings.',
};

type PolicyOptions = Omit<PolicyRequest, 'text'>;
type Source = { document: vscode.TextDocument; version: number; range?: vscode.Range };

const defaultPolicy: PolicyOptions = {
  stage: 'input',
  profile: 'privacy',
  formattedPhones: false,
  connectionStrings: false,
  stripeKeys: false,
  literals: [],
};

const stages = [
  { label: 'Input', detail: 'Text you intend to send to a model or another destination.', value: 'input' },
  { label: 'Output', detail: 'A reply or other generated text you selected for review.', value: 'output' },
  { label: 'Retrieval', detail: 'Copied context or retrieved text you selected for review.', value: 'retrieval' },
  { label: 'Tool', detail: 'Tool argument text selected for local review.', value: 'tool' },
] as const;

const profiles = [
  { label: 'Privacy', detail: 'Block supported secrets and mask supported personal details.', value: 'privacy' },
  { label: 'Secrets', detail: 'Block supported secret patterns.', value: 'secrets' },
  { label: 'Audit', detail: 'Block supported secrets and report selected invisible controls as warnings.', value: 'audit' },
  { label: 'JSON Validation', detail: 'Check JSON syntax and the User schema when configured.', value: 'json' },
  { label: 'Tool Validation', detail: 'Validate JSON arguments against the configured tool schema.', value: 'tool' },
] as const;

const extras = [
  { label: 'Formatted phone numbers', value: 'formattedPhones' },
  { label: 'Connection strings', value: 'connectionStrings' },
  { label: 'Stripe-shaped keys', value: 'stripeKeys' },
  { label: 'Custom blocked literals', value: 'literals' },
] as const;

const actionLabels: Record<PolicyResult['action'], string> = {
  allow: 'Accepted', redact: 'Redacted', warn: 'Warning', block: 'Blocked', error: 'Check failed',
};

interface FindingsReport {
  source: Source;
  offset: number;
  action: PolicyResult['action'];
  findings: PolicyResult['findings'];
}

interface Draft {
  uri: vscode.Uri;
  text: string;
}

interface PendingDraft {
  controller: AbortController;
  sourceUri: string;
}

function notifyError(error: unknown): void {
  if (error instanceof CheckError && error.code === 'cancelled') {
    return;
  }
  const message = error instanceof CheckError ? runtimeErrorMessages[error.code] : undefined;
  void vscode.window.showErrorMessage(message ?? 'GuardTrellis could not complete the operation.');
}

function supportedWindow(): boolean {
  const localWorkspace = vscode.workspace.workspaceFolders?.every(folder => folder.uri.scheme === 'file');
  if (vscode.env.uiKind !== vscode.UIKind.Desktop || vscode.env.remoteName || localWorkspace === false) {
    void vscode.window.showWarningMessage('GuardTrellis is available in local VS Code desktop windows.');
    return false;
  }
  if (!vscode.workspace.isTrusted) {
    void vscode.window.showWarningMessage('GuardTrellis requires a trusted workspace to run Python.');
    return false;
  }
  return true;
}

function containsPath(directory: string, candidate: string): boolean {
  const child = relative(directory, candidate);
  return child === '' || (child !== '..' && !child.startsWith(`..${sep}`) && !isAbsolute(child));
}

function normalizeLineEndings(text: string): string {
  return text.replace(/\r\n?/g, '\n');
}

async function pythonPath(): Promise<string> {
  const configured = vscode.workspace.getConfiguration('guardtrellis').get<string>('pythonPath');
  if (!configured || !isAbsolute(configured) || configured.includes('\0')) {
    throw new CheckError('invalid-runtime-path');
  }

  let runtimePaths: string[];
  try {
    runtimePaths = await Promise.all([realpath(configured), realpath(dirname(configured))]);
  } catch {
    throw new CheckError('runtime-unavailable');
  }

  for (const folder of vscode.workspace.workspaceFolders ?? []) {
    const workspacePath = folder.uri.fsPath;
    const canonicalWorkspace = await realpath(workspacePath).catch(() => workspacePath);
    if (containsPath(workspacePath, configured) || runtimePaths.some(path => containsPath(canonicalWorkspace, path))) {
      throw new CheckError('invalid-runtime-path');
    }
  }

  // Invoking the configured link preserves Python's virtual environment discovery.
  return configured;
}

function userSetting(name: string): unknown {
  return vscode.workspace.getConfiguration('guardtrellis').inspect(name)?.globalValue;
}

function schemaSetting(name: string): object | undefined {
  const schema = userSetting(name);
  if (schema === undefined || schema === null) {
    return undefined;
  }
  if (typeof schema !== 'object' || Array.isArray(schema)) {
    throw new CheckError('invalid-policy-configuration');
  }
  return schema;
}

function parseLiterals(input: string): string[] | undefined {
  if (input.length > 800_000) {
    return undefined;
  }
  try {
    const values: unknown = JSON.parse(input);
    if (Array.isArray(values) && values.length > 0 && values.length <= 128 && values.every(value =>
      typeof value === 'string' && value.length > 0 && [...value].length <= 1024,
    )) {
      return values;
    }
  } catch {
    // JSON parse errors may contain custom literal text.
  }
  return undefined;
}

function validToolName(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '' && [...value].length <= 128;
}

async function choosePolicy(token: vscode.CancellationToken): Promise<PolicyOptions | undefined> {
  const stage = await vscode.window.showQuickPick(stages, {
    title: 'GuardTrellis: Choose Text Stage',
    placeHolder: 'Choose the stage for this local check',
  }, token);
  if (!stage) {
    return undefined;
  }
  const profile = await vscode.window.showQuickPick(profiles.filter(item => item.value !== 'tool' || stage.value === 'tool'), {
    title: 'GuardTrellis: Choose Policy',
    placeHolder: 'Choose how to check the text',
  }, token);
  if (!profile) {
    return undefined;
  }
  const schema = profile.value === 'json' ? schemaSetting('jsonSchema') :
    profile.value === 'tool' ? schemaSetting('toolSchema') : undefined;
  let allowedToolName: string | undefined;
  let toolName: string | undefined;
  if (profile.value === 'tool') {
    const configuredName = userSetting('toolName');
    if (!schema || !validToolName(configuredName)) {
      void vscode.window.showWarningMessage('Set guardtrellis.toolName and guardtrellis.toolSchema in User Settings to validate tool arguments.');
      return undefined;
    }
    allowedToolName = configuredName;
    toolName = await vscode.window.showInputBox({
      title: 'GuardTrellis: Proposed Tool Name',
      prompt: 'Enter the proposed tool name to compare with your configured allowed tool.',
      value: allowedToolName,
      validateInput: value => validToolName(value) ? undefined : 'Enter a nonempty tool name of up to 128 characters.',
    }, token);
    if (toolName === undefined) {
      return undefined;
    }
  }

  const modifiers = await vscode.window.showQuickPick(
    extras.filter(item => item.value !== 'formattedPhones' || profile.value === 'privacy'),
    {
      canPickMany: true,
      title: 'GuardTrellis: Optional Checks',
      placeHolder: 'Select any additional checks, or continue with none',
    },
    token,
  );
  if (!modifiers) {
    return undefined;
  }
  const selected = new Set(modifiers.map(item => item.value));
  let literals: string[] = [];
  if (selected.has('literals')) {
    const entry = await vscode.window.showInputBox({
      title: 'GuardTrellis: Custom Blocked Literals',
      prompt: 'Enter a JSON array of up to 128 nonempty strings, 1,024 Unicode characters each. Values apply to this check.',
      password: true,
      validateInput: value => parseLiterals(value) ? undefined : 'Enter a JSON array of 1–128 nonempty strings within the length limit.',
    }, token);
    if (entry === undefined) {
      return undefined;
    }
    const parsed = parseLiterals(entry);
    if (!parsed) {
      throw new CheckError('invalid-policy-configuration');
    }
    literals = parsed;
  }
  return {
    stage: stage.value,
    profile: profile.value,
    formattedPhones: selected.has('formattedPhones'),
    connectionStrings: selected.has('connectionStrings'),
    stripeKeys: selected.has('stripeKeys'),
    literals,
    schema,
    toolName,
    allowedToolName,
  };
}

async function checkWithProgress(title: string, bridgePath: string, request: PolicyRequest, controller: AbortController) {
  const interpreter = await pythonPath();
  return vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title, cancellable: true },
    async (_progress, token) => {
      if (token.isCancellationRequested) {
        controller.abort();
      }
      const cancellation = token.onCancellationRequested(() => controller.abort());
      try {
        return await checkPolicy(interpreter, bridgePath, request, controller.signal);
      } finally {
        cancellation.dispose();
      }
    },
  );
}

export function activate(context: vscode.ExtensionContext): void {
  const bridgePath = context.asAbsolutePath('runtime/policy.py');
  const changes = new vscode.EventEmitter<vscode.Uri>();
  let draft: Draft | undefined;
  let pending: PendingDraft | undefined;
  let latest: FindingsReport | undefined;
  const checks = new Set<AbortController>();

  function isActiveDraft(): boolean {
    const document = vscode.window.activeTextEditor?.document;
    return draft !== undefined && document?.uri.toString() === draft.uri.toString() &&
      normalizeLineEndings(document.getText()) === normalizeLineEndings(draft.text);
  }

  function updateContext(): void {
    void vscode.commands.executeCommand('setContext', 'guardtrellis.canCopy', isActiveDraft());
    void vscode.commands.executeCommand('setContext', 'guardtrellis.hasDraft', Boolean(draft || pending || latest));
    void vscode.commands.executeCommand('setContext', 'guardtrellis.hasFindings', Boolean(latest?.findings.length));
  }

  function matchesPreviewTab(tab: vscode.Tab, uri: vscode.Uri): boolean {
    return tab.input instanceof vscode.TabInputText && tab.input.uri.toString() === uri.toString();
  }

  function previewTabs(uri: vscode.Uri): vscode.Tab[] {
    return vscode.window.tabGroups.all.flatMap(group => group.tabs).filter(tab => matchesPreviewTab(tab, uri));
  }

  async function closePreview(uri: vscode.Uri): Promise<void> {
    const tabs = previewTabs(uri);
    if (tabs.length > 0) {
      await vscode.window.tabGroups.close(tabs, true);
    }
  }

  async function erasePreview(uri: vscode.Uri): Promise<void> {
    const key = uri.toString();
    const document = vscode.workspace.textDocuments.find(candidate => candidate.uri.toString() === key);
    if (!document || document.getText() === '') {
      return;
    }

    // Virtual document changes cross from the extension host to the editor asynchronously.
    await new Promise<void>(resolve => {
      const changed = vscode.workspace.onDidChangeTextDocument(event => {
        if (event.document === document && event.document.getText() === '') {
          finish();
        }
      });
      const closed = vscode.workspace.onDidCloseTextDocument(candidate => {
        if (candidate === document) {
          finish();
        }
      });
      const deadline = setTimeout(finish, 1000);
      function finish(): void {
        clearTimeout(deadline);
        changed.dispose();
        closed.dispose();
        resolve();
      }
      changes.fire(uri);
    });
  }

  async function clearDraft(): Promise<void> {
    const previous = draft;
    draft = undefined;
    latest = undefined;
    updateContext();
    if (previous) {
      await erasePreview(previous.uri);
      await closePreview(previous.uri);
    }
  }

  async function runDraftCheck(mode: 'default' | 'selection' | 'file'): Promise<void> {
    if (!supportedWindow()) {
      return;
    }
    const editor = vscode.window.activeTextEditor;
    if (mode === 'file' && editor?.document.uri.scheme !== 'file') {
      void vscode.window.showInformationMessage('Open a local file before running an active-file check.');
      return;
    }
    if (!editor || !['file', 'untitled'].includes(editor.document.uri.scheme) || (mode !== 'file' && (
      editor.selections.length !== 1 || editor.selection.isEmpty
    ))) {
      void vscode.window.showInformationMessage('Select one non-empty range of text in an editor first.');
      return;
    }

    const source: Source = {
      document: editor.document,
      version: editor.document.version,
      range: mode === 'file' ? undefined : editor.selection,
    };
    const sourceUri = source.document.uri.toString();
    pending?.controller.abort();
    const controller = new AbortController();
    pending = { controller, sourceUri };
    checks.add(controller);
    const prompts = new vscode.CancellationTokenSource();
    controller.signal.addEventListener('abort', () => prompts.cancel(), { once: true });
    let preview: Draft | undefined;
    try {
      await clearDraft();
      if (controller.signal.aborted) {
        return;
      }
      if (mode === 'file') {
        const confirm = await vscode.window.showQuickPick([{
          label: 'Check entire active file',
          detail: 'Use the current editor contents, including unsaved changes.',
        }], {
          title: 'GuardTrellis: Confirm Active File Check',
          placeHolder: 'The entire active file will be checked locally. Continue or press Escape.',
        }, prompts.token);
        if (!confirm) {
          return;
        }
      }
      const options = mode === 'default' ? defaultPolicy : await choosePolicy(prompts.token);
      if (!options || controller.signal.aborted || source.document.version !== source.version) {
        return;
      }

      const text = source.document.getText(source.range);
      const offset = source.range ? source.document.offsetAt(source.range.start) : 0;
      const title = mode === 'file' ? 'GuardTrellis: Checking active file' : 'GuardTrellis: Checking selected text';
      const result = await checkWithProgress(title, bridgePath, { ...options, text }, controller);
      if (pending?.controller !== controller || controller.signal.aborted) {
        return;
      }
      latest = { source, offset, action: result.action, findings: result.findings };
      updateContext();
      if (result.action === 'block') {
        void vscode.window.showWarningMessage('GuardTrellis blocked this draft. Run GuardTrellis: Show Findings for details.');
        return;
      }
      if (result.action === 'error') {
        void vscode.window.showErrorMessage('GuardTrellis could not complete the policy check. No draft was prepared.');
        return;
      }
      if (typeof result.text !== 'string') {
        throw new CheckError('invalid-response');
      }

      preview = {
        uri: vscode.Uri.from({ scheme: previewScheme, path: '/Checked Draft.txt', query: randomUUID() }),
        text: result.text,
      };
      draft = preview;
      const document = await vscode.workspace.openTextDocument(preview.uri);
      if (draft !== preview || controller.signal.aborted) {
        return;
      }
      if (normalizeLineEndings(document.getText()) !== normalizeLineEndings(preview.text)) {
        throw new CheckError('invalid-response');
      }
      await vscode.window.showTextDocument(document, { preview: false });
      if (draft !== preview || controller.signal.aborted) {
        await closePreview(preview.uri);
        return;
      }
      updateContext();
      if (result.action === 'warn') {
        void vscode.window.showWarningMessage('GuardTrellis reported warnings and kept the draft unchanged. Review the findings before copying.');
        return;
      }
      const notice = result.action === 'redact'
        ? 'GuardTrellis masked supported personal information. Review the checked draft before copying.'
        : 'GuardTrellis accepted the selected text. Review the checked draft before copying.';
      void vscode.window.showInformationMessage(notice);
    } catch (error) {
      if (pending?.controller === controller && !controller.signal.aborted) {
        if (preview && draft === preview) {
          await clearDraft();
        }
        notifyError(error);
      }
    } finally {
      prompts.dispose();
      checks.delete(controller);
      if (pending?.controller === controller) {
        pending = undefined;
        updateContext();
      }
    }
  }

  async function showFindings(): Promise<void> {
    if (!supportedWindow()) {
      return;
    }
    const report = latest;
    if (!report || report.findings.length === 0) {
      void vscode.window.showInformationMessage('There are no findings to show for the latest GuardTrellis check.');
      return;
    }

    const document = report.source.document;
    const items = report.findings.map(finding => {
      const position = finding.start < finding.end ? document.positionAt(report.offset + finding.start) : undefined;
      return {
        label: finding.code,
        description: position ? `Line ${position.line + 1}, column ${position.character + 1}` : 'No source range',
        finding,
      };
    });
    const picked = await vscode.window.showQuickPick(items, {
      title: `GuardTrellis: ${actionLabels[report.action]} · ${items.length} ${items.length === 1 ? 'finding' : 'findings'}`,
      placeHolder: 'Select a finding to jump to its location in the source editor',
    });
    if (!picked || report !== latest || document.isClosed || document.version !== report.source.version ||
        picked.finding.start === picked.finding.end) {
      return;
    }
    const start = document.positionAt(report.offset + picked.finding.start);
    // Navigate without selecting the matched value in the source.
    await vscode.window.showTextDocument(document, { selection: new vscode.Range(start, start) });
  }

  async function copyDraft(): Promise<void> {
    if (!supportedWindow() || !draft || !isActiveDraft()) {
      return;
    }
    try {
      await vscode.env.clipboard.writeText(draft.text);
      void vscode.window.showInformationMessage('GuardTrellis copied the checked draft.');
    } catch {
      void vscode.window.showErrorMessage('GuardTrellis could not write to the clipboard.');
    }
  }

  async function discardDraft(): Promise<void> {
    pending?.controller.abort();
    pending = undefined;
    await clearDraft();
  }

  async function checkSetup(): Promise<void> {
    if (!supportedWindow()) {
      return;
    }
    const controller = new AbortController();
    checks.add(controller);
    try {
      const result = await checkWithProgress('GuardTrellis: Checking Python setup', bridgePath, {
        ...defaultPolicy, text: setupFixture,
      }, controller);
      if (!controller.signal.aborted) {
        if (result.action !== 'allow' || result.text !== setupFixture) {
          throw new CheckError('invalid-response');
        }
        void vscode.window.showInformationMessage('GuardTrellis checked a sample draft successfully.');
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        notifyError(error);
      }
    } finally {
      checks.delete(controller);
    }
  }

  context.subscriptions.push(
    changes,
    { dispose: () => { checks.forEach(check => check.abort()); draft = undefined; latest = undefined; } },
    vscode.workspace.registerTextDocumentContentProvider(previewScheme, {
      onDidChange: changes.event,
      provideTextDocumentContent: uri => draft?.uri.toString() === uri.toString() ? draft.text : '',
    }),
    vscode.window.onDidChangeActiveTextEditor(updateContext),
    vscode.window.tabGroups.onDidChangeTabs(({ closed }) => {
      const current = draft;
      if (current && closed.some(tab => matchesPreviewTab(tab, current.uri)) && previewTabs(current.uri).length === 0) {
        void discardDraft().catch(notifyError);
      }
    }),
    vscode.workspace.onDidChangeTextDocument(event => {
      const changed = event.document.uri.toString();
      if (event.contentChanges.length === 0) {
        return;
      }
      const sourceChanged = pending?.sourceUri === changed || latest?.source.document === event.document;
      const previewChanged = draft?.uri.toString() === changed &&
        normalizeLineEndings(event.document.getText()) !== normalizeLineEndings(draft.text);
      if (sourceChanged || previewChanged) {
        void discardDraft().catch(notifyError);
      }
    }),
    vscode.workspace.onDidCloseTextDocument(document => {
      const closedUri = document.uri.toString();
      if (draft?.uri.toString() === closedUri || pending?.sourceUri === closedUri || latest?.source.document === document) {
        void discardDraft().catch(notifyError);
      }
    }),
    vscode.commands.registerCommand('guardtrellis.prepareDraft', () => runDraftCheck('default')),
    vscode.commands.registerCommand('guardtrellis.checkWithPolicy', () => runDraftCheck('selection')),
    vscode.commands.registerCommand('guardtrellis.checkActiveFile', () => runDraftCheck('file')),
    vscode.commands.registerCommand('guardtrellis.showFindings', showFindings),
    vscode.commands.registerCommand('guardtrellis.copyDraft', copyDraft),
    vscode.commands.registerCommand('guardtrellis.discardDraft', discardDraft),
    vscode.commands.registerCommand('guardtrellis.checkSetup', checkSetup),
  );
  updateContext();
}
