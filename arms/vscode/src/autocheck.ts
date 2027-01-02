// Automatic checks: open documents are checked after each change or save (debounced), and the
// findings go to the Problems panel as diagnostics that name finding codes, never the text.
// Each check sends the whole document to `guardtrellis check --protocol 1` and shows the
// SDK's answer; a document past the protocol's text limits (100,000 characters, 400,000 UTF-8
// bytes) is not sent and says it was not checked: the arm neither splits nor scans text itself. Checks run in the binary, off the UI
// thread; a newer edit cancels a stale run, and at most MAX_CONCURRENT run at once. Secrets
// only by default.
//
// Nothing here ever looks like a clean file when it was not checked: a file over the size
// limit, a file that could not be checked, and every file while the binary is missing get an
// informational "not checked" diagnostic, until that changes.
import * as vscode from 'vscode';
import { CheckError, overTextLimit, type CheckResult, type Finding, type Request } from './protocol';
import { LIMITS } from './protocol.generated';

export const DEBOUNCE_MS = 500;
export const MAX_CONCURRENT = 2;
export const DEFAULT_MAX_FILE_SIZE = 400_000; // editor protocol v1's byte limit
export const DIAGNOSTIC_SOURCE = 'GuardTrellis';
export const NOT_CHECKED = 'not-checked';
export const CHECKED_SCHEMES: ReadonlySet<string> = new Set(['file', 'untitled']);

export type AutoCheckPolicy = 'secrets' | 'privacy';

export interface AutoCheckSettings {
  enabled: boolean;
  policy: AutoCheckPolicy;
  maxFileSize: number;
}

export interface AutoCheckDeps {
  /** `uri`: the document checked, so the check can run in its workspace folder. */
  check(request: Request, signal: AbortSignal, uri: vscode.Uri): Promise<CheckResult>;
  settings(): AutoCheckSettings;
  /** Workspace trust: nothing is checked in an untrusted workspace. */
  trusted(): boolean;
  /**
   * The binary cannot be used (missing, refused, unverified, incompatible): checks pause until
   * reset(). Returns the short reason the "not checked" diagnostics give.
   */
  unavailable(error: CheckError): string;
}

/** Errors that say the binary cannot be used at all, as opposed to this one document. */
export const UNAVAILABLE: ReadonlySet<string> = new Set([
  'binary-missing', 'invalid-binary-path', 'binary-unavailable', 'binary-unverified', 'incompatible-binary',
]);

const failureReasons: Record<string, string> = {
  timeout: 'the check timed out',
  'invalid-input': 'the text is not valid Unicode',
  'input-too-large': 'the file is too large to send',
  'invalid-response': 'the binary gave an invalid answer',
  'binary-failure': 'the binary failed',
};

function severity(action: CheckResult['action']): vscode.DiagnosticSeverity {
  // Warning, not Error, and a zero-width range: quick fixes and agent context that act on an
  // error's range must not pick the flagged value up.
  return action === 'block' ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
}

const actionWords: Record<CheckResult['action'], string> = {
  allow: 'reported', warn: 'warning', redact: 'would be masked', block: 'blocked', error: 'check failed',
};

/** One diagnostic per finding: the code and what it means, at the finding's start only. */
export function toDiagnostics(document: vscode.TextDocument, result: CheckResult): vscode.Diagnostic[] {
  const diagnostics: vscode.Diagnostic[] = [];
  if (result.action === 'error') {
    const codes = [...new Set(result.findings.map(finding => finding.code))].join(', ') || 'no reason given';
    diagnostics.push(notice(`GuardTrellis could not check this file (${codes}).`, vscode.DiagnosticSeverity.Warning));
  }
  for (const finding of result.findings as Finding[]) {
    if (result.action === 'error') {
      continue;
    }
    const at = finding.end > finding.start ? document.positionAt(finding.start) : new vscode.Position(0, 0);
    const diagnostic = new vscode.Diagnostic(
      new vscode.Range(at, at), `GuardTrellis: ${finding.code} (${actionWords[result.action]})`, severity(result.action),
    );
    diagnostic.source = DIAGNOSTIC_SOURCE;
    diagnostic.code = finding.code;
    diagnostics.push(diagnostic);
  }
  return diagnostics;
}

function notice(message: string, level = vscode.DiagnosticSeverity.Information): vscode.Diagnostic {
  const diagnostic = new vscode.Diagnostic(new vscode.Range(0, 0, 0, 0), message, level);
  diagnostic.source = DIAGNOSTIC_SOURCE;
  diagnostic.code = NOT_CHECKED;
  return diagnostic;
}

export function utf8Size(text: string, limit: number): number {
  // Each UTF-16 code unit is at least one UTF-8 byte, so a long string is over the limit
  // without encoding it.
  return text.length > limit ? text.length : Buffer.byteLength(text, 'utf8');
}

export class AutoChecker implements vscode.Disposable {
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly running = new Map<string, AbortController>();
  private readonly waiting = new Map<string, vscode.TextDocument>();
  private active = 0;
  private paused: string | undefined;
  private disposed = false;

  constructor(private readonly diagnostics: vscode.DiagnosticCollection, private readonly deps: AutoCheckDeps) {}

  get runningCount(): number {
    return this.active;
  }

  /** Why checks are paused (the binary cannot be used), or undefined when they run. */
  get pausedReason(): string | undefined {
    return this.paused;
  }

  /** Check `document` after the debounce delay, cancelling any check of an older version. */
  schedule(document: vscode.TextDocument, delay = DEBOUNCE_MS): void {
    const key = document.uri.toString();
    this.cancel(key);
    if (this.disposed || !CHECKED_SCHEMES.has(document.uri.scheme) || document.isClosed || !this.deps.trusted()) {
      return;
    }
    if (!this.deps.settings().enabled) {
      this.diagnostics.delete(document.uri);
      return;
    }
    if (this.paused !== undefined) {
      this.diagnostics.set(document.uri, [notice(`GuardTrellis did not check this file: ${this.paused}.`)]);
      return;
    }
    this.timers.set(key, setTimeout(() => {
      this.timers.delete(key);
      this.waiting.set(key, document);
      this.pump();
    }, delay));
  }

  /** Stop checking `uri` and remove its diagnostics (closed document). */
  forget(uri: vscode.Uri): void {
    this.cancel(uri.toString());
    this.diagnostics.delete(uri);
  }

  /** Settings or the binary changed: resume after a pause, and start again from a clean slate. */
  reset(): void {
    for (const key of [...this.timers.keys(), ...this.running.keys(), ...this.waiting.keys()]) {
      this.cancel(key);
    }
    this.paused = undefined;
    this.diagnostics.clear();
  }

  dispose(): void {
    this.disposed = true;
    this.reset();
  }

  private cancel(key: string): void {
    const timer = this.timers.get(key);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(key);
    }
    this.waiting.delete(key);
    this.running.get(key)?.abort();
    this.running.delete(key);
  }

  private pump(): void {
    while (!this.disposed && this.paused === undefined && this.active < MAX_CONCURRENT && this.waiting.size > 0) {
      const [key, document] = this.waiting.entries().next().value as [string, vscode.TextDocument];
      this.waiting.delete(key);
      void this.run(key, document);
    }
  }

  private pause(error: CheckError, document: vscode.TextDocument): void {
    if (this.paused === undefined) {
      this.paused = this.deps.unavailable(error);
    }
    this.diagnostics.set(document.uri, [notice(`GuardTrellis did not check this file: ${this.paused}.`)]);
    for (const [key, waiting] of this.waiting) {
      this.waiting.delete(key);
      this.diagnostics.set(waiting.uri, [notice(`GuardTrellis did not check this file: ${this.paused}.`)]);
    }
  }

  private async run(key: string, document: vscode.TextDocument): Promise<void> {
    const controller = new AbortController();
    this.running.set(key, controller);
    this.active += 1;
    const version = document.version;
    const stale = () => controller.signal.aborted || this.disposed || document.isClosed || document.version !== version;
    try {
      const settings = this.deps.settings();
      const text = document.getText();
      if (!settings.enabled || text.length === 0) {
        this.diagnostics.delete(document.uri);
        return;
      }
      const tooLarge = utf8Size(text, settings.maxFileSize) > settings.maxFileSize
        ? `it is larger than ${settings.maxFileSize} bytes (guardtrellis.autoCheck.maxFileSize)`
        : overTextLimit(text)
          ? `it is longer than ${LIMITS.textMaxLength} characters, the most a check takes`
          : undefined;
      if (tooLarge !== undefined) {
        this.diagnostics.set(document.uri, [notice(`GuardTrellis did not check this file: ${tooLarge}.`)]);
        return;
      }
      // An automatic check: a file's content, checked unasked, so inline suppression markers in
      // it never hide a finding (the binary decides it like an agent's event).
      const request: Request = {
        text, stage: 'retrieval', profile: settings.policy,
        formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [], automatic: true,
      };
      const result = await this.deps.check(request, controller.signal, document.uri);
      if (stale()) {
        return;
      }
      this.diagnostics.set(document.uri, toDiagnostics(document, result));
    } catch (error) {
      if (stale() || (error instanceof CheckError && error.code === 'cancelled')) {
        return;
      }
      if (error instanceof CheckError && UNAVAILABLE.has(error.code)) {
        this.pause(error, document);
        return;
      }
      const reason = error instanceof CheckError ? failureReasons[error.code] ?? error.code : 'unexpected error';
      this.diagnostics.set(document.uri, [notice(`GuardTrellis could not check this file: ${reason}.`, vscode.DiagnosticSeverity.Warning)]);
    } finally {
      if (this.running.get(key) === controller) {
        this.running.delete(key);
      }
      this.active -= 1;
      this.pump();
    }
  }
}
