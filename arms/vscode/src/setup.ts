// Activation-time setup, all through the binary:
// - `guardtrellis self-install --manifest-sha256 <digest> --dry-run --json` says, writing
//   nothing, whether the bundled build would be placed at delivery's stable path
//   (~/.local/share/guardtrellis/bin/guardtrellis, or
//   %LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe), which hooks name. Only
//   after the user allowed it does the same command without --dry-run write there, so after
//   an extension update the stable path moves to the new version in one switch. A CLI the
//   user installed another way is never replaced (`foreign`). The layout, lock, receipt and
//   switch are the SDK's, not reimplemented here.
// - `guardtrellis doctor --json` checks the installation; its problems are surfaced.
import { isAbsolute } from 'node:path';
import type { GuardTrellisClient } from './client';
import { decodeUtf8 } from './process';

export const SELF_INSTALL_TIMEOUT_MS = 120_000;
export const DOCTOR_TIMEOUT_MS = 60_000;
const LIMITS = { stdout: 256 * 1024, stderr: 64 * 1024 } as const;

export type PlaceStatus = 'installed' | 'unchanged' | 'kept' | 'foreign' | 'would-install';
const STATUSES: readonly string[] = ['installed', 'unchanged', 'kept', 'foreign', 'would-install'];

export interface Placed {
  status: PlaceStatus;
  stablePath: string;
  /** The version at the stable path (for kept and foreign: the one kept; null if unknown). */
  version: string | null;
}

export type PlaceResult = { ok: true; placed: Placed } | { ok: false; reason: string };

function readJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(decodeUtf8(bytes));
  } catch {
    return undefined;
  }
}

function firstLine(bytes: Uint8Array): string {
  let message = '';
  try {
    message = decodeUtf8(bytes);
  } catch {
    // Not text: say nothing more.
  }
  return message.replace(/\s+/g, ' ').trim().slice(0, 300);
}

/**
 * Place the bundled build (checked against its manifest's SHA-256) at the stable path, or with
 * `dryRun` only say what would happen.
 */
export async function placeStable(
  client: GuardTrellisClient, manifestSha256: string, cwd: string, signal: AbortSignal, dryRun = false,
): Promise<PlaceResult> {
  const args = ['self-install', '--manifest-sha256', manifestSha256, '--json', ...(dryRun ? ['--dry-run'] : [])];
  const result = await client.run(args, { cwd, signal, timeoutMs: SELF_INSTALL_TIMEOUT_MS, limits: LIMITS });
  const answer = readJson(result.stdout) as Partial<Record<string, unknown>> | undefined;
  if (result.exitCode !== 0 || !answer) {
    return { ok: false, reason: firstLine(result.stderr) || `self-install exited with ${result.exitCode}` };
  }
  const { status, stable_path: stablePath, version } = answer;
  // A dry run writes nothing, and only a dry run says what it would do.
  const inconsistent = dryRun ? status === 'installed' : status === 'would-install';
  if (typeof status !== 'string' || !STATUSES.includes(status) || inconsistent
    || typeof stablePath !== 'string' || !isAbsolute(stablePath) || stablePath.includes('\0')
    || !(typeof version === 'string' || (version === null && status === 'foreign'))) {
    return { ok: false, reason: 'self-install gave an answer this extension does not understand' };
  }
  return { ok: true, placed: { status: status as PlaceStatus, stablePath, version } };
}

export interface DoctorCheck {
  name: string;
  message: string;
  fix?: string;
}

export type DoctorResult = { ok: true; problems: DoctorCheck[]; report: string } | { ok: false; reason: string };

/** `doctor --json`: the checks that warn (not information), and a readable report. */
export async function runDoctor(
  client: GuardTrellisClient, cwd: string, signal: AbortSignal, workspaceFolders: readonly string[] = [],
): Promise<DoctorResult> {
  // PATH for doctor only: it looks the host CLIs up on it (never `check` or `install`), and
  // never inside a workspace folder (an activated .venv/bin, a direnv bin/).
  const result = await client.run(['doctor', '--json'], {
    cwd, signal, timeoutMs: DOCTOR_TIMEOUT_MS, limits: LIMITS, path: true, excludeFromPath: workspaceFolders,
  });
  const answer = readJson(result.stdout) as { checks?: unknown } | undefined;
  if ((result.exitCode !== 0 && result.exitCode !== 1) || !answer || !Array.isArray(answer.checks)) {
    return { ok: false, reason: firstLine(result.stderr) || `doctor exited with ${result.exitCode}` };
  }
  const problems: DoctorCheck[] = [];
  const lines: string[] = [];
  for (const item of answer.checks as unknown[]) {
    if (item === null || typeof item !== 'object') {
      continue;
    }
    const { name, ok, info, message, fix } = item as Record<string, unknown>;
    if (typeof name !== 'string' || typeof message !== 'string') {
      continue;
    }
    const state = info === true ? 'info' : ok === true ? 'ok' : 'warn';
    lines.push(`${state.padEnd(5)} ${name}: ${message}${state === 'warn' && typeof fix === 'string' ? ` -- fix: ${fix}` : ''}`);
    if (state === 'warn') {
      problems.push({ name, message, ...(typeof fix === 'string' ? { fix } : {}) });
    }
  }
  return { ok: true, problems, report: `${lines.join('\n')}\n` };
}
