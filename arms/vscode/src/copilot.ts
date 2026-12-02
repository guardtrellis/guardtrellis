// "Set Up GitHub Copilot Hooks": `guardtrellis install copilot --scope project --dry-run`
// shows what would change, and the same command without --dry-run applies it once the user
// confirms. The binary writes the file (safely, refusing links); this module only runs it.
// The dry run never echoes other values from the config (the binary masks them).
import { decodeUtf8, type ProcessResult } from './process';

export const INSTALL_ARGS = ['install', 'copilot', '--scope', 'project'] as const;
export const DRY_RUN_ARGS = [...INSTALL_ARGS, '--dry-run'] as const;
export const INSTALL_TIMEOUT_MS = 30_000;
export const INSTALL_LIMITS = { stdout: 256 * 1024, stderr: 64 * 1024 } as const;
const MESSAGE_LIMIT = 600;

export type Runner = (args: readonly string[], cwd: string, signal: AbortSignal) => Promise<ProcessResult>;

export type Plan =
  | { kind: 'change'; preview: string }
  | { kind: 'unchanged'; preview: string }
  | { kind: 'refused'; message: string };

function text(bytes: Uint8Array): string {
  try {
    return decodeUtf8(bytes);
  } catch {
    return '';
  }
}

/** A short, single-paragraph message from the binary's stderr, for an error notification. */
export function shortMessage(bytes: Uint8Array): string {
  const message = text(bytes).replace(/\s+/g, ' ').trim();
  return message.length > MESSAGE_LIMIT ? `${message.slice(0, MESSAGE_LIMIT - 1)}…` : message;
}

/** Run the dry run in the project folder `cwd` and say what it would do. */
export async function plan(run: Runner, cwd: string, signal: AbortSignal): Promise<Plan> {
  const result = await run(DRY_RUN_ARGS, cwd, signal);
  if (result.exitCode !== 0) {
    return { kind: 'refused', message: shortMessage(result.stderr) };
  }
  const preview = text(result.stdout);
  if (preview.trim() === '') {
    return { kind: 'refused', message: '' };
  }
  const lines = preview.trim().split('\n');
  const unchanged = lines.every(line => line.endsWith(': no change'));
  return { kind: unchanged ? 'unchanged' : 'change', preview };
}

export type Applied = { ok: true; message: string } | { ok: false; message: string; changed?: boolean };

/**
 * Apply what the user saw: dry-run again, and install only if the preview is unchanged, so a
 * file edited in the meantime is never overwritten with a plan the user did not review.
 */
export async function apply(run: Runner, cwd: string, reviewed: string, signal: AbortSignal): Promise<Applied> {
  const again = await plan(run, cwd, signal);
  if (again.kind === 'refused') {
    return { ok: false, message: again.message };
  }
  if (again.preview !== reviewed) {
    return { ok: false, message: '', changed: true };
  }
  const result = await run(INSTALL_ARGS, cwd, signal);
  if (result.exitCode !== 0) {
    return { ok: false, message: shortMessage(result.stderr) };
  }
  return { ok: true, message: shortMessage(result.stdout) };
}
