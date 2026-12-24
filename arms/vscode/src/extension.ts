import { randomUUID } from 'node:crypto';
import { lstat, readFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import * as vscode from 'vscode';
import {
  AutoChecker, DEFAULT_MAX_FILE_SIZE, UNAVAILABLE as autoCheckUnavailable, type AutoCheckPolicy, type AutoCheckSettings,
} from './autocheck';
import { resolveBinary, type BinaryInfo } from './binary';
import { GuardTrellisClient } from './client';
import {
  apply, COPILOT_GAPS, HOOK_LIMITS, HOOK_TIMEOUT_MS, insideFolder, maskHookFile, plan, POLICIES, type HookAction, type HookPolicy,
  type Runner,
} from './hooks';
import { CheckError, type CheckResult as PolicyResult, type Request as PolicyRequest } from './protocol';
import { placeStable, runDoctor, type DoctorCheck, type Placed } from './setup';
import { Status } from './status';

const previewScheme = 'guardtrellis-preview';
const setupScheme = 'guardtrellis-setup';
const setupFixture = 'GuardTrellis setup check.';
// Whether the user allowed the extension to place its binary at the stable path: 'allowed' or
// 'declined' (asked once; a command that needs it asks again).
const CONSENT_KEY = 'guardtrellis.stablePathConsent';
// Settings changes that need the binary checked again come in bursts (and reach every window).
export const PREPARE_DEBOUNCE_MS = 1_500;
const SHARED_HOOKS_INSTALLS = 'GuardTrellis installed at its default location by install.sh, install.ps1 or this extension '
  + '(Homebrew, the macOS pkg, Scoop and winget install elsewhere, and their users\' tool calls are denied)';
const installHint = 'Install the GuardTrellis extension built for your platform, which includes the binary, '
  + 'or install the guardtrellis command and set guardtrellis.binaryPath in User Settings to its absolute path.';
const errorMessages: Record<string, string> = {
  'binary-missing': `GuardTrellis could not find its binary. ${installHint}`,
  'invalid-binary-path': 'Set guardtrellis.binaryPath in User Settings to the absolute path of a guardtrellis executable outside this workspace.',
  'binary-unavailable': 'The GuardTrellis binary could not be started. Check that it exists and is executable, or reinstall the extension.',
  'binary-unverified': 'The bundled GuardTrellis binary does not match the build it was made from (its manifest). Reinstall the extension.',
  'incompatible-binary': 'The GuardTrellis binary does not speak editor protocol 1. Install the GuardTrellis version that matches this extension.',
  'invalid-input': 'The selected text could not be processed as valid Unicode.',
  'input-too-large': 'The selected text exceeds the GuardTrellis input limit. Select a smaller draft.',
  timeout: 'The GuardTrellis check timed out. Try again with a smaller draft, or run GuardTrellis: Check Setup.',
  'invalid-response': 'The GuardTrellis binary returned an invalid response. Run GuardTrellis: Check Setup.',
  'binary-failure': 'The GuardTrellis binary could not complete the check. Run GuardTrellis: Check Setup.',
  'invalid-policy-configuration': 'The selected policy settings are invalid. Check the GuardTrellis User Settings.',
};
const settingsErrors: ReadonlySet<string> = new Set(['binary-missing', 'invalid-binary-path', 'binary-unavailable', 'incompatible-binary']);
// Short reasons for the status bar and the "not checked" diagnostics.
const unavailableReasons: Record<string, string> = {
  'binary-missing': 'the GuardTrellis binary is missing',
  'invalid-binary-path': 'guardtrellis.binaryPath is not an acceptable path',
  'binary-unavailable': 'the GuardTrellis binary cannot be started',
  'binary-unverified': 'the bundled binary failed its build check',
  'incompatible-binary': 'the GuardTrellis binary does not speak protocol 1',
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
  { label: 'Privacy', detail: 'Mask supported secrets and personal details in a draft (Input); block them in other text.', value: 'privacy' },
  { label: 'Secrets', detail: 'Mask supported secrets in a draft (Input); block them in other text.', value: 'secrets' },
  { label: 'Audit', detail: 'Report every finding as a warning and keep the text unchanged.', value: 'audit' },
  { label: 'JSON Validation', detail: 'Check JSON syntax and the User schema when configured.', value: 'json' },
  { label: 'Tool Validation', detail: 'Validate JSON arguments against the configured tool schema.', value: 'tool' },
] as const;

// Connection strings and Stripe-shaped keys are always checked, as for hooks: no options.
const extras = [
  { label: 'Formatted phone numbers', value: 'formattedPhones' },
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
  const message = error instanceof CheckError ? errorMessages[error.code] : undefined;
  const fixable = error instanceof CheckError && settingsErrors.has(error.code);
  void (fixable
    ? vscode.window.showErrorMessage(message ?? '', 'Open User Settings')
    : vscode.window.showErrorMessage(message ?? 'GuardTrellis could not complete the operation.')
  ).then(choice => {
    if (choice === 'Open User Settings') {
      void vscode.commands.executeCommand('workbench.action.openSettings', 'guardtrellis.binaryPath');
    }
  });
}

function supportedWindow(): boolean {
  const localWorkspace = vscode.workspace.workspaceFolders?.every(folder => folder.uri.scheme === 'file');
  if (vscode.env.uiKind !== vscode.UIKind.Desktop || vscode.env.remoteName || localWorkspace === false) {
    void vscode.window.showWarningMessage('GuardTrellis is available in local VS Code desktop windows.');
    return false;
  }
  if (!vscode.workspace.isTrusted) {
    void vscode.window.showWarningMessage('GuardTrellis requires a trusted workspace.');
    return false;
  }
  return true;
}

function normalizeLineEndings(text: string): string {
  return text.replace(/\r\n?/g, '\n');
}

// Settings are read from User Settings only: a workspace cannot point the extension at
// another binary, or weaken its checks.
function userSetting(name: string): unknown {
  return vscode.workspace.getConfiguration('guardtrellis').inspect(name)?.globalValue;
}

function autoCheckSettings(): AutoCheckSettings {
  const enabled = userSetting('autoCheck.enabled');
  const policy = userSetting('autoCheck.policy');
  const size = userSetting('autoCheck.maxFileSize');
  return {
    enabled: typeof enabled === 'boolean' ? enabled : true,
    policy: policy === 'privacy' ? 'privacy' : 'secrets' satisfies AutoCheckPolicy,
    maxFileSize: typeof size === 'number' && Number.isSafeInteger(size) && size >= 0 ? size : DEFAULT_MAX_FILE_SIZE,
  };
}

function hookPolicy(): HookPolicy {
  const policy = userSetting('hooks.policy');
  return (POLICIES as readonly unknown[]).includes(policy) ? policy as HookPolicy : 'agent-default';
}

function localFolders(): string[] {
  return (vscode.workspace.workspaceFolders ?? []).filter(folder => folder.uri.scheme === 'file').map(folder => folder.uri.fsPath);
}

function schemaSetting(name: string): Record<string, unknown> | undefined {
  const schema = userSetting(name);
  if (schema === undefined || schema === null) {
    return undefined;
  }
  if (typeof schema !== 'object' || Array.isArray(schema)) {
    throw new CheckError('invalid-policy-configuration');
  }
  return schema as Record<string, unknown>;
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
    connectionStrings: false,
    stripeKeys: false,
    literals,
    schema,
    toolName,
    allowedToolName,
  };
}

async function checkWithProgress(
  title: string, client: GuardTrellisClient, request: PolicyRequest, controller: AbortController, cwd?: string,
) {
  return vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title, cancellable: true },
    async (_progress, token) => {
      if (token.isCancellationRequested) {
        controller.abort();
      }
      const cancellation = token.onCancellationRequested(() => controller.abort());
      try {
        return await client.check(request, controller.signal, cwd);
      } finally {
        cancellation.dispose();
      }
    },
  );
}

/** What activation hands back: `ready` settles once the start-up setup has run. */
export interface GuardTrellisApi {
  ready: Promise<void>;
}

export function activate(context: vscode.ExtensionContext): GuardTrellisApi {
  const locate = () => resolveBinary({
    extensionPath: context.extensionPath,
    configuredPath: userSetting('binaryPath'),
    workspaceFolders: localFolders(),
  });
  const client = new GuardTrellisClient(locate);
  const changes = new vscode.EventEmitter<vscode.Uri>();
  const setupDocuments = new Map<string, string>();
  const setupChanges = new vscode.EventEmitter<vscode.Uri>();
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
      const result = await checkWithProgress(title, client, { ...options, text }, controller, checkFolder(source.document.uri));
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
        // The codes say why (a limit, an incomplete check); never the text.
        const codes = [...new Set(result.findings.map(finding => finding.code))].join(', ') || 'no reason given';
        void vscode.window.showErrorMessage(`GuardTrellis could not complete the policy check (${codes}). No draft was prepared.`);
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
        ? 'GuardTrellis masked supported secrets or personal information. Review the checked draft before copying.'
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

  const status = new Status(vscode.window.createStatusBarItem('guardtrellis.status', vscode.StatusBarAlignment.Left, 0));
  const diagnostics = vscode.languages.createDiagnosticCollection('guardtrellis');
  // The stable path the bundled binary was placed at (self-install); hooks name only that.
  let placed: Placed | undefined;
  let placeProblem: string | undefined;
  let doctorReport: string | undefined;
  let doctorProblems: DoctorCheck[] = [];
  const hooksClient = new GuardTrellisClient(async () => {
    const resolved = await locate();
    if (resolved.source === 'configured') {
      return resolved;
    }
    if (!placed) {
      throw new CheckError('binary-unavailable');
    }
    return { path: placed.stablePath, source: 'configured' };
  });

  function trusted(): boolean {
    return vscode.workspace.isTrusted;
  }

  /**
   * Where `check` runs for a document: its workspace folder in a trusted workspace, so the
   * project's GuardTrellis config applies as it does for hooks; the temporary folder otherwise.
   */
  function checkFolder(uri: vscode.Uri | undefined): string {
    const folder = uri && trusted() ? vscode.workspace.getWorkspaceFolder(uri) : undefined;
    return folder?.uri.scheme === 'file' ? folder.uri.fsPath : tmpdir();
  }

  const autoCheck = new AutoChecker(diagnostics, {
    check: (request, signal, uri) => client.check(request, signal, checkFolder(uri)),
    settings: autoCheckSettings,
    trusted,
    unavailable: error => {
      const reason = unavailableReasons[error.code] ?? 'the GuardTrellis binary cannot be used';
      status.setUnavailable(reason);
      return reason;
    },
  });

  function checkOpenDocuments(): void {
    if (!trusted()) {
      return;
    }
    for (const document of vscode.workspace.textDocuments) {
      autoCheck.schedule(document);
    }
  }

  function workingFolder(): string {
    return localFolders()[0] ?? homedir();
  }

  let consentAsked = false;
  let consentFlow: Promise<void> = Promise.resolve();

  /**
   * Whether the extension may write the stable path (integrator decision: ask once). With
   * `interactive`, a command that needs it asks again in a dialog.
   */
  async function mayPlace(stablePath: string, interactive: boolean): Promise<boolean> {
    const stored = context.globalState.get<string>(CONSENT_KEY);
    if (stored === 'allowed') {
      return true;
    }
    if (!interactive && (stored === 'declined' || consentAsked)) {
      return false;
    }
    consentAsked = true;
    const allow = 'Allow';
    const why = `GuardTrellis would like to place its binary at ${stablePath}, the path agent hooks run, so they keep `
      + 'working when this extension updates. It stays there if you uninstall the extension; a GuardTrellis you '
      + 'installed another way is never replaced.';
    const choice = interactive
      ? await vscode.window.showWarningMessage('Allow GuardTrellis to place its binary for hooks?', { modal: true, detail: why }, allow)
      : await vscode.window.showInformationMessage(why, allow, 'Not now');
    if (choice === allow) {
      await context.globalState.update(CONSENT_KEY, 'allowed');
      return true;
    }
    if (choice === 'Not now') {
      await context.globalState.update(CONSENT_KEY, 'declined');
    }
    return false;
  }

  /**
   * Check the binary, place the bundled one at the stable path (once the user allowed it), and
   * run doctor. On activation and when the binary setting changes; never blocks activation,
   * never uses the network. `interactive`: a command needs the stable path and may ask.
   */
  async function prepare(interactive = false): Promise<void> {
    const controller = new AbortController();
    checks.add(controller);
    try {
      let binary: BinaryInfo;
      try {
        binary = await client.binary(controller.signal);
      } catch (error) {
        if (error instanceof CheckError && error.code !== 'cancelled') {
          status.setUnavailable(unavailableReasons[error.code] ?? 'the GuardTrellis binary cannot be used');
        }
        return;
      }
      status.setUnavailable(undefined);
      placed = undefined;
      placeProblem = undefined;
      if (binary.source === 'bundled' && binary.manifestSha256) {
        const digest = binary.manifestSha256;
        const failed = (error: unknown) => ({ ok: false as const, reason: error instanceof CheckError ? error.code : 'unexpected error' });
        // What would happen, writing nothing; the stable path is written only with consent, and
        // only when it is empty or holds a copy this extension placed.
        let result = await placeStable(client, digest, tmpdir(), controller.signal, true).catch(failed);
        if (result.ok && result.placed.status === 'would-install') {
          const stablePath = result.placed.stablePath;
          if (interactive || context.globalState.get<string>(CONSENT_KEY) === 'allowed') {
            result = await mayPlace(stablePath, interactive)
              ? await placeStable(client, digest, tmpdir(), controller.signal).catch(failed)
              : { ok: false, reason: `you have not allowed GuardTrellis to place its binary at ${stablePath}` };
          } else {
            if (!consentAsked && context.globalState.get<string>(CONSENT_KEY) === undefined) {
              // Asked without holding up start-up; allowing runs the setup again.
              consentFlow = mayPlace(stablePath, false).then(allowed => (allowed ? prepare() : undefined));
            }
            result = { ok: false, reason: `you have not allowed GuardTrellis to place its binary at ${stablePath} yet` };
          }
        }
        if (result.ok) {
          placed = result.placed;
        } else {
          placeProblem = result.reason;
        }
      }
      const doctor = await runDoctor(
        placed || binary.source === 'configured' ? hooksClient : client, workingFolder(), controller.signal, localFolders(),
      ).catch((error: unknown) => ({ ok: false as const, reason: error instanceof CheckError ? error.code : 'unexpected error' }));
      doctorProblems = doctor.ok ? [...doctor.problems] : [{ name: 'doctor', message: `could not run: ${doctor.reason}` }];
      if (placeProblem !== undefined) {
        doctorProblems.unshift({
          name: 'stable binary',
          message: `the bundled binary is not at the stable path hooks use: ${placeProblem}`,
          fix: 'run GuardTrellis: Set Up GitHub Copilot Hooks, which asks, or GuardTrellis: Check Setup',
        });
      }
      doctorReport = doctor.ok ? doctor.report : undefined;
      status.setProblems(doctorProblems.length);
    } finally {
      checks.delete(controller);
    }
  }

  let prepareTimer: ReturnType<typeof setTimeout> | undefined;
  /** prepare() once a burst of settings changes is over. */
  function schedulePrepare(): void {
    if (prepareTimer !== undefined) {
      clearTimeout(prepareTimer);
    }
    prepareTimer = setTimeout(() => {
      prepareTimer = undefined;
      void prepare().then(checkOpenDocuments);
    }, PREPARE_DEBOUNCE_MS);
  }

  async function checkSetup(): Promise<void> {
    if (!supportedWindow()) {
      return;
    }
    const controller = new AbortController();
    checks.add(controller);
    try {
      const result = await checkWithProgress('GuardTrellis: Checking setup', client, {
        ...defaultPolicy, text: setupFixture,
      }, controller);
      const binary = await client.binary(controller.signal);
      if (!controller.signal.aborted) {
        if (result.action !== 'allow' || result.text !== setupFixture) {
          throw new CheckError('invalid-response');
        }
        status.setUnavailable(undefined);
        if (autoCheck.pausedReason !== undefined) {
          autoCheck.reset();
          checkOpenDocuments();
        }
        await prepare();
        const where = binary.source === 'bundled' ? 'the bundled binary' : 'the binary set in guardtrellis.binaryPath';
        const stable = placed ? ` Hooks use ${placed.stablePath}.` : '';
        const problems = doctorProblems.length
          ? ` ${doctorProblems.length} setup ${doctorProblems.length === 1 ? 'problem remains' : 'problems remain'}. Run GuardTrellis: Show Setup Report.`
          : '';
        void vscode.window.showInformationMessage(
          `GuardTrellis ${binary.version} (${where}) checked a sample draft successfully.${stable}${problems}`,
        );
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error instanceof CheckError && autoCheckUnavailable.has(error.code)) {
          status.setUnavailable(unavailableReasons[error.code] ?? 'the GuardTrellis binary cannot be used');
        }
        notifyError(error);
      }
    } finally {
      checks.delete(controller);
    }
  }

  async function showSetupReport(): Promise<void> {
    await prepare();
    const lines = doctorProblems.length
      ? ['Problems:', ...doctorProblems.map(item => `- ${item.name}: ${item.message}${item.fix ? ` (fix: ${item.fix})` : ''}`), '']
      : ['No problems found.', ''];
    if (placed) {
      const version = placed.version ?? 'version unknown';
      lines.push(placed.status === 'foreign'
        ? `Hooks use the GuardTrellis you installed at ${placed.stablePath} (${version}); this extension leaves it as it is.`
        : `Hooks use the stable binary at ${placed.stablePath} (GuardTrellis ${version}).`, '');
    }
    if (doctorReport) {
      lines.push('guardtrellis doctor:', doctorReport);
    }
    await showReadOnly('/GuardTrellis setup report.txt', lines.join('\n'));
  }

  async function showReadOnly(path: string, content: string): Promise<vscode.Uri> {
    const uri = vscode.Uri.from({ scheme: setupScheme, path, query: randomUUID() });
    setupDocuments.set(uri.toString(), content);
    const document = await vscode.workspace.openTextDocument(uri);
    await vscode.window.showTextDocument(document, { preview: true, viewColumn: vscode.ViewColumn.Beside });
    return uri;
  }

  async function forgetReadOnly(uri: vscode.Uri): Promise<void> {
    setupDocuments.delete(uri.toString());
    setupChanges.fire(uri);
    await closePreview(uri);
  }

  /** The hook file's current content for the diff, when it is a small regular file. */
  async function currentContent(path: string): Promise<string> {
    try {
      const info = await lstat(path);
      // Values GuardTrellis did not write (an env value, say) are hidden: this document can be
      // read by other extensions.
      return info.isFile() && info.size <= 256 * 1024 ? maskHookFile(await readFile(path, 'utf8')) : '';
    } catch {
      return '';
    }
  }

  async function pickRepository(purpose: string): Promise<vscode.WorkspaceFolder | undefined> {
    const folders = (vscode.workspace.workspaceFolders ?? []).filter(folder => folder.uri.scheme === 'file');
    const folder = folders.length > 1
      ? await vscode.window.showWorkspaceFolderPick({ placeHolder: purpose })
      : folders[0];
    if (!folder) {
      if (folders.length === 0) {
        void vscode.window.showInformationMessage('Open the repository\'s root folder first.');
      }
      return undefined;
    }
    if (!(await lstat(join(folder.uri.fsPath, '.git')).then(() => true, () => false))) {
      // The binary writes to the nearest repository root: refuse anything above this folder.
      void vscode.window.showWarningMessage(
        'GuardTrellis sets up shared hooks only in a repository\'s root folder (the one holding .git). Open that folder and run the command again.',
      );
      return undefined;
    }
    return folder;
  }

  let hookRefresh: Promise<void> = Promise.resolve();

  async function changeHooks(action: HookAction, folder?: vscode.WorkspaceFolder): Promise<void> {
    const controller = new AbortController();
    checks.add(controller);
    const run: Runner = (args, cwd, signal) => hooksClient.run(args, {
      cwd, signal, timeoutMs: HOOK_TIMEOUT_MS, limits: HOOK_LIMITS,
    });
    const cwd = folder?.uri.fsPath ?? workingFolder();
    const what = action.scope === 'user' ? 'GitHub Copilot hooks' : 'shared GitHub Copilot hooks for this repository';
    const verb = action.kind === 'install' ? 'set up' : 'remove';
    try {
      // After a write, prepare() briefly clears the stable path while checking it.
      // Let the diff close immediately, but wait for that refresh before the next plan.
      // A refresh that never settles must not hold this command once it is cancelled.
      await Promise.race([
        hookRefresh,
        new Promise<void>(resolve => controller.signal.addEventListener('abort', () => resolve(), { once: true })),
      ]);
      if (controller.signal.aborted) {
        return;
      }
      if (!placed && (await locate().then(found => found.source === 'bundled', () => false))) {
        await prepare(true);
        if (!placed) {
          void vscode.window.showErrorMessage(`GuardTrellis cannot ${verb} ${what}: its binary is not at the stable path hooks use`
            + `${placeProblem ? ` (${placeProblem})` : ''}. Run GuardTrellis: Show Setup Report.`);
          return;
        }
      }
      const planned = await plan(run, action, cwd, controller.signal);
      if (planned.kind === 'refused') {
        void vscode.window.showErrorMessage(planned.message
          ? `GuardTrellis did not ${verb} ${what}: ${planned.message}`
          : `GuardTrellis did not ${verb} ${what}.`);
        return;
      }
      if (planned.kind === 'unchanged') {
        void vscode.window.showInformationMessage(action.kind === 'install'
          ? `GuardTrellis ${what} are already set up this way.`
          : `There are no GuardTrellis ${what} to remove.`);
        return;
      }
      if (folder && !insideFolder(planned.target, folder.uri.fsPath)) {
        void vscode.window.showErrorMessage(`GuardTrellis did not ${verb} ${what}: the change is not inside ${folder.name}.`);
        return;
      }
      const opened: vscode.Uri[] = [];
      try {
        if (planned.target) {
          const before = vscode.Uri.from({ scheme: setupScheme, path: `${planned.target.path} (now)`, query: randomUUID() });
          const after = vscode.Uri.from({ scheme: setupScheme, path: `${planned.target.path} (after)`, query: randomUUID() });
          setupDocuments.set(before.toString(), await currentContent(planned.target.path));
          setupDocuments.set(after.toString(), planned.target.after ?? '');
          opened.push(before, after);
          await vscode.commands.executeCommand('vscode.diff', before, after, `GuardTrellis: ${what} (dry run)`, { preview: true });
        } else {
          opened.push(await showReadOnly(`/${what} (dry run).txt`, planned.preview));
        }
        const detail = action.kind === 'remove'
          ? 'GitHub Copilot will then run without GuardTrellis\'s checks.'
          : action.scope === 'project'
            ? 'This file is shared by Copilot CLI users and the Copilot cloud agent. Each environment needs '
              + `${SHARED_HOOKS_INSTALLS}, or Copilot denies tool calls. It names no user or machine path. `
              + COPILOT_GAPS
            : 'This sets up your local Copilot CLI. The cloud agent needs separate repository setup. '
              + `The hooks run ${placed?.stablePath ?? 'the GuardTrellis binary'}, which stays in place when the `
              + `extension updates or is uninstalled. ${COPILOT_GAPS}`;
        const confirm = action.kind === 'install' ? 'Apply' : 'Remove';
        const choice = await vscode.window.showWarningMessage(
          `${action.kind === 'install' ? 'Apply' : 'Remove'} the ${what} shown?`, { modal: true, detail }, confirm,
        );
        if (choice !== confirm || controller.signal.aborted) {
          return;
        }
        const applied = await apply(run, action, cwd, planned.preview, controller.signal);
        if (applied.ok) {
          void vscode.window.showInformationMessage(action.kind === 'install'
            ? `GuardTrellis set up ${what}.`
            : `GuardTrellis removed ${what}.`);
          hookRefresh = prepare().catch(notifyError);
        } else if (applied.changed) {
          void vscode.window.showWarningMessage('The hook file changed after the dry run. Run the command again to review the new changes.');
        } else {
          void vscode.window.showErrorMessage(applied.message
            ? `GuardTrellis did not ${verb} ${what}: ${applied.message}`
            : `GuardTrellis did not ${verb} ${what}.`);
        }
      } finally {
        for (const uri of opened) {
          await forgetReadOnly(uri);
        }
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        notifyError(error);
      }
    } finally {
      checks.delete(controller);
    }
  }

  async function setupCopilot(): Promise<void> {
    if (supportedWindow()) {
      await changeHooks({ kind: 'install', scope: 'user', policy: hookPolicy() });
    }
  }

  async function setupCopilotProject(): Promise<void> {
    if (!supportedWindow()) {
      return;
    }
    const proceed = await vscode.window.showWarningMessage(
      'Set up GitHub Copilot hooks for everyone who uses this repository?',
      {
        modal: true,
        detail: 'GuardTrellis will write .github/hooks/guardtrellis.json, which you commit. Every collaborator, '
          + 'and the Copilot cloud agent, then needs GuardTrellis installed at its default location, or Copilot '
          + 'denies their tool calls. For your own use, run GuardTrellis: Set Up GitHub Copilot Hooks instead.',
      },
      'Continue',
    );
    if (proceed !== 'Continue') {
      return;
    }
    const folder = await pickRepository('Choose the repository to set up shared GitHub Copilot hooks in');
    if (folder) {
      await changeHooks({ kind: 'install', scope: 'project', policy: hookPolicy() }, folder);
    }
  }

  async function removeHooks(): Promise<void> {
    if (!supportedWindow()) {
      return;
    }
    const picked = await vscode.window.showQuickPick([
      { label: 'GitHub Copilot hooks (yours)', description: '~/.copilot/hooks', scope: 'user' as const },
      { label: 'Shared GitHub Copilot hooks (this repository)', description: '.github/hooks', scope: 'project' as const },
    ], { title: 'GuardTrellis: Remove Hooks', placeHolder: 'Choose which hooks to remove' });
    if (!picked) {
      return;
    }
    if (picked.scope === 'user') {
      await changeHooks({ kind: 'remove', scope: 'user' });
      return;
    }
    const folder = await pickRepository('Choose the repository to remove shared GitHub Copilot hooks from');
    if (folder) {
      await changeHooks({ kind: 'remove', scope: 'project' }, folder);
    }
  }

  context.subscriptions.push(
    changes,
    setupChanges,
    // AutoChecker clears its diagnostics while cancelling outstanding checks.
    { dispose: () => {
      autoCheck.dispose();
      diagnostics.dispose();
    } },
    status,
    { dispose: () => { checks.forEach(check => check.abort()); draft = undefined; latest = undefined; } },
    vscode.workspace.registerTextDocumentContentProvider(setupScheme, {
      onDidChange: setupChanges.event,
      provideTextDocumentContent: uri => setupDocuments.get(uri.toString()) ?? '',
    }),
    vscode.workspace.onDidOpenTextDocument(document => autoCheck.schedule(document)),
    vscode.workspace.onDidSaveTextDocument(document => autoCheck.schedule(document)),
    vscode.workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('guardtrellis')) {
        status.setChecking(autoCheckSettings().enabled);
        autoCheck.reset();
        if (event.affectsConfiguration('guardtrellis.binaryPath')) {
          // Only the binary setting needs the binary checked (and self-install) again.
          schedulePrepare();
        } else {
          checkOpenDocuments();
        }
      }
    }),
    { dispose: () => { if (prepareTimer !== undefined) { clearTimeout(prepareTimer); } } },
    vscode.workspace.onDidGrantWorkspaceTrust(checkOpenDocuments),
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
      autoCheck.schedule(event.document);
      const sourceChanged = pending?.sourceUri === changed || latest?.source.document === event.document;
      const previewChanged = draft?.uri.toString() === changed &&
        normalizeLineEndings(event.document.getText()) !== normalizeLineEndings(draft.text);
      if (sourceChanged || previewChanged) {
        void discardDraft().catch(notifyError);
      }
    }),
    vscode.workspace.onDidCloseTextDocument(document => {
      autoCheck.forget(document.uri);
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
    vscode.commands.registerCommand('guardtrellis.showSetupReport', showSetupReport),
    vscode.commands.registerCommand('guardtrellis.setupCopilot', setupCopilot),
    vscode.commands.registerCommand('guardtrellis.setupCopilotProject', setupCopilotProject),
    vscode.commands.registerCommand('guardtrellis.removeHooks', removeHooks),
  );
  updateContext();
  status.setChecking(autoCheckSettings().enabled);
  checkOpenDocuments();
  let ready = Promise.resolve();
  if (trusted()) {
    // The binary and doctor once at start-up: local processes only, never the network.
    ready = prepare().then(() => {
      if (doctorProblems.length > 0) {
        void vscode.window.showWarningMessage(
          `GuardTrellis found ${doctorProblems.length} setup ${doctorProblems.length === 1 ? 'problem' : 'problems'}: ${doctorProblems[0]?.name}: ${doctorProblems[0]?.message}`,
          'Show Setup Report',
        ).then(choice => {
          if (choice === 'Show Setup Report') {
            void showSetupReport();
          }
        });
      }
    });
  }
  return { ready: ready.then(() => consentFlow) };
}
