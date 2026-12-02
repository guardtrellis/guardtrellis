// Automatic checks: open documents are checked after each change or save (debounced), and the
// findings go to the Problems panel as diagnostics that name finding codes, never the text.
// Checks run in the binary, off the UI thread; a newer edit cancels a stale run, and at most
// MAX_CONCURRENT run at once. Files over the size limit are skipped. Secrets only by default.
import * as vscode from 'vscode';
import { CheckError, type CheckResult, type Finding, type Request } from './protocol';

export const DEBOUNCE_MS = 500;
export const MAX_CONCURRENT = 2;
export const DEFAULT_MAX_FILE_SIZE = 1_000_000;
// The protocol takes 100,000 characters and 400,000 UTF-8 bytes per request. A chunk of at
// most 100,000 UTF-16 code units fits both (at most 3 UTF-8 bytes per code unit). Larger
// files go in overlapping chunks, so a value cut by one boundary is whole in the next chunk.
export const CHUNK_UNITS = 100_000;
export const CHUNK_OVERLAP = 16_384;
export const DIAGNOSTIC_SOURCE = 'GuardTrellis';
export const CHECKED_SCHEMES: ReadonlySet<string> = new Set(['file', 'untitled']);

export type AutoCheckPolicy = 'secrets' | 'privacy';

export interface AutoCheckSettings {
  enabled: boolean;
  policy: AutoCheckPolicy;
  maxFileSize: number;
}

export interface AutoCheckDeps {
  check(request: Request, signal: AbortSignal): Promise<CheckResult>;
  settings(): AutoCheckSettings;
  /** The binary cannot be used (missing, refused, incompatible): checks pause until reset(). */
  unavailable(error: CheckError): void;
}

/** Errors that say the binary cannot be used at all, as opposed to this one document. */
const UNAVAILABLE: ReadonlySet<string> = new Set([
  'binary-missing', 'invalid-binary-path', 'binary-unavailable', 'incompatible-binary',
]);

export interface Span {
  start: number;
  end: number;
}

function isLowSurrogate(text: string, index: number): boolean {
  const unit = text.charCodeAt(index);
  return unit >= 0xdc00 && unit <= 0xdfff;
}

/** Overlapping spans covering `text`, each at most `size` UTF-16 code units, never splitting a pair. */
export function chunkSpans(text: string, size = CHUNK_UNITS, overlap = CHUNK_OVERLAP): Span[] {
  if (overlap * 2 >= size) {
    throw new RangeError('overlap must be less than half the chunk size');
  }
  const spans: Span[] = [];
  let start = 0;
  for (;;) {
    let end = Math.min(text.length, start + size);
    if (end < text.length) {
      // End after a line break when one falls in the last part of the chunk.
      const lineEnd = text.lastIndexOf('\n', end - 1) + 1;
      if (lineEnd > start + overlap * 2) {
        end = lineEnd;
      } else if (isLowSurrogate(text, end)) {
        end -= 1;
      }
    }
    spans.push({ start, end });
    if (end >= text.length) {
      return spans;
    }
    start = end - overlap;
    if (isLowSurrogate(text, start)) {
      start -= 1;
    }
  }
}

export interface PlacedFinding extends Finding {
  action: CheckResult['action'];
}

/** Findings of every chunk in document offsets, with duplicates from the overlaps merged. */
export function mergeFindings(parts: Array<{ offset: number; result: CheckResult }>): PlacedFinding[] {
  const placed: PlacedFinding[] = [];
  for (const { offset, result } of parts) {
    for (const finding of result.findings) {
      const positioned = finding.end > finding.start;
      placed.push({
        code: finding.code,
        start: positioned ? finding.start + offset : 0,
        end: positioned ? finding.end + offset : 0,
        action: result.action,
      });
    }
  }
  placed.sort((a, b) => a.start - b.start || a.end - b.end || a.code.localeCompare(b.code));
  const merged: PlacedFinding[] = [];
  for (const finding of placed) {
    const same = merged.find(other => other.code === finding.code && (
      finding.end === 0 ? other.end === 0 : other.end > 0 && finding.start < other.end && other.start < finding.end
    ));
    if (!same) {
      merged.push({ ...finding });
      continue;
    }
    same.start = Math.min(same.start, finding.start);
    same.end = Math.max(same.end, finding.end);
    if (severityRank(finding.action) > severityRank(same.action)) {
      same.action = finding.action;
    }
  }
  return merged;
}

function severityRank(action: CheckResult['action']): number {
  return { allow: 0, warn: 1, redact: 2, error: 3, block: 4 }[action];
}

function severity(action: CheckResult['action']): vscode.DiagnosticSeverity {
  switch (action) {
    case 'block': return vscode.DiagnosticSeverity.Error;
    case 'redact':
    case 'warn':
    case 'error': return vscode.DiagnosticSeverity.Warning;
    default: return vscode.DiagnosticSeverity.Information;
  }
}

const actionWords: Record<CheckResult['action'], string> = {
  allow: 'reported', warn: 'warning', redact: 'would be masked', block: 'blocked', error: 'check failed',
};

export function toDiagnostics(document: vscode.TextDocument, findings: PlacedFinding[]): vscode.Diagnostic[] {
  return findings.map(finding => {
    const range = finding.end > finding.start
      ? new vscode.Range(document.positionAt(finding.start), document.positionAt(finding.end))
      : new vscode.Range(0, 0, 0, 0);
    // The finding code and what it means for the text; never the text itself.
    const diagnostic = new vscode.Diagnostic(
      range, `GuardTrellis: ${finding.code} (${actionWords[finding.action]})`, severity(finding.action),
    );
    diagnostic.source = DIAGNOSTIC_SOURCE;
    diagnostic.code = finding.code;
    return diagnostic;
  });
}

function failureDiagnostic(reason: string): vscode.Diagnostic {
  const diagnostic = new vscode.Diagnostic(
    new vscode.Range(0, 0, 0, 0), `GuardTrellis could not check this file (${reason}).`,
    vscode.DiagnosticSeverity.Warning,
  );
  diagnostic.source = DIAGNOSTIC_SOURCE;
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
  private paused = false;
  private disposed = false;

  constructor(private readonly diagnostics: vscode.DiagnosticCollection, private readonly deps: AutoCheckDeps) {}

  get runningCount(): number {
    return this.active;
  }

  /** Check `document` after the debounce delay, cancelling any check of an older version. */
  schedule(document: vscode.TextDocument, delay = DEBOUNCE_MS): void {
    const key = document.uri.toString();
    this.cancel(key);
    if (this.disposed || this.paused || !CHECKED_SCHEMES.has(document.uri.scheme) || document.isClosed) {
      return;
    }
    const settings = this.deps.settings();
    if (!settings.enabled) {
      this.diagnostics.delete(document.uri);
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

  /** Settings changed: resume after a pause, and start again from a clean slate. */
  reset(): void {
    for (const key of [...this.timers.keys(), ...this.running.keys(), ...this.waiting.keys()]) {
      this.cancel(key);
    }
    this.paused = false;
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
    while (!this.disposed && !this.paused && this.active < MAX_CONCURRENT && this.waiting.size > 0) {
      const [key, document] = this.waiting.entries().next().value as [string, vscode.TextDocument];
      this.waiting.delete(key);
      void this.run(key, document);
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
      if (!settings.enabled || text.length === 0 || utf8Size(text, settings.maxFileSize) > settings.maxFileSize) {
        this.diagnostics.delete(document.uri);
        return;
      }
      const parts: Array<{ offset: number; result: CheckResult }> = [];
      for (const span of chunkSpans(text)) {
        const request: Request = {
          text: text.slice(span.start, span.end), stage: 'input', profile: settings.policy,
          formattedPhones: false, connectionStrings: false, stripeKeys: false, literals: [],
        };
        parts.push({ offset: span.start, result: await this.deps.check(request, controller.signal) });
        if (stale()) {
          return;
        }
      }
      const diagnostics = toDiagnostics(document, mergeFindings(parts));
      if (parts.some(part => part.result.action === 'error')) {
        diagnostics.unshift(failureDiagnostic('the check reported an error'));
      }
      this.diagnostics.set(document.uri, diagnostics);
    } catch (error) {
      if (stale() || (error instanceof CheckError && error.code === 'cancelled')) {
        return;
      }
      if (error instanceof CheckError && UNAVAILABLE.has(error.code)) {
        this.paused = true;
        this.diagnostics.delete(document.uri);
        this.deps.unavailable(error);
        return;
      }
      const reason = error instanceof CheckError ? error.code : 'unexpected error';
      this.diagnostics.set(document.uri, [failureDiagnostic(reason)]);
    } finally {
      if (this.running.get(key) === controller) {
        this.running.delete(key);
      }
      this.active -= 1;
      this.pump();
    }
  }
}
