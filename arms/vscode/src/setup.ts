// Activation-time setup, all through the binary:
// - `guardtrellis self-install --sha256 <digest> --json` places the verified bundled binary at
//   delivery's stable path (~/.local/share/guardtrellis/bin/guardtrellis, or
//   %LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe), which hooks name. It runs
//   on every activation, so after an extension update the stable path moves to the new
//   version in one switch; the same version is left as it is. The layout, receipt and switch
//   are the SDK's, not reimplemented here.
// - `guardtrellis doctor --json` checks the installation; its problems are surfaced.
import { isAbsolute } from 'node:path';
import type { GuardTrellisClient } from './client';
import { decodeUtf8 } from './process';

export const SELF_INSTALL_TIMEOUT_MS = 120_000;
export const DOCTOR_TIMEOUT_MS = 60_000;
const LIMITS = { stdout: 256 * 1024, stderr: 64 * 1024 } as const;

export interface Placed {
  status: 'installed' | 'unchanged' | 'kept';
  stablePath: string;
  version: string;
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

/** Place the bundled binary (checked against `sha256`) at the stable path. */
export async function placeStable(client: GuardTrellisClient, sha256: string, cwd: string, signal: AbortSignal): Promise<PlaceResult> {
  const result = await client.run(['self-install', '--sha256', sha256, '--json'], {
    cwd, signal, timeoutMs: SELF_INSTALL_TIMEOUT_MS, limits: LIMITS,
  });
  const answer = readJson(result.stdout) as Partial<Record<string, unknown>> | undefined;
  if (result.exitCode !== 0 || !answer) {
    return { ok: false, reason: firstLine(result.stderr) || `self-install exited with ${result.exitCode}` };
  }
  const { status, stable_path: stablePath, version } = answer;
  if ((status !== 'installed' && status !== 'unchanged' && status !== 'kept')
    || typeof stablePath !== 'string' || !isAbsolute(stablePath) || stablePath.includes('\0')
    || typeof version !== 'string') {
    return { ok: false, reason: 'self-install gave an answer this extension does not understand' };
  }
  return { ok: true, placed: { status, stablePath, version } };
}

export interface DoctorCheck {
  name: string;
  message: string;
  fix?: string;
}

export type DoctorResult = { ok: true; problems: DoctorCheck[]; report: string } | { ok: false; reason: string };

/** `doctor --json`: the checks that warn (not information), and a readable report. */
export async function runDoctor(client: GuardTrellisClient, cwd: string, signal: AbortSignal): Promise<DoctorResult> {
  // PATH for doctor only: it looks the host CLIs up on it (never `check` or `install`).
  const result = await client.run(['doctor', '--json'], {
    cwd, signal, timeoutMs: DOCTOR_TIMEOUT_MS, limits: LIMITS, path: true,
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
