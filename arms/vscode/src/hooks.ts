// GitHub Copilot hooks, set up and removed through the binary: `guardtrellis install copilot`
// and `guardtrellis uninstall copilot`. The binary writes the file (safely, refusing links);
// this module only runs it, always with the extension's own explicit `--policy`, and never
// reads a policy from an existing hook file.
//
// - User scope (~/.copilot/hooks/guardtrellis.json) is the default.
// - Project scope (.github/hooks/guardtrellis.json, shared with collaborators and the cloud
//   agent) only on explicit request, always `--portable`: the shared file names delivery's
//   stable path as each shell expands it, never this computer's path or user name.
//
// Hooks run the stable binary (`guardtrellis self-install`), never the extension's versioned
// folder, so they keep working across extension updates and after it is uninstalled.
import { isAbsolute } from 'node:path';
import { containsPath } from './binary';
import { decodeUtf8, type ProcessResult } from './process';

export type Scope = 'user' | 'project';
export const POLICIES = ['agent-default', 'secrets', 'privacy', 'audit'] as const;
export type HookPolicy = typeof POLICIES[number];

export type HookAction =
  | { kind: 'install'; scope: Scope; policy: HookPolicy }
  | { kind: 'remove'; scope: Scope };

export const HOOK_TIMEOUT_MS = 30_000;
export const HOOK_LIMITS = { stdout: 256 * 1024, stderr: 64 * 1024 } as const;
const MESSAGE_LIMIT = 600;

/** What Copilot hooks cannot do (docs/spec/decision-table.md, host-capabilities.md). */
export const COPILOT_GAPS = 'VS Code agent mode is outside this setup. '
  + 'These hooks check tool calls and tool output. They do not check prompts. '
  + 'A machine that stops the hook\'s shell, or stalls for 30 seconds, lets the tool call through. '
  + 'A failed tool\'s error text reaches the agent unchecked. '
  + 'A replaced tool result is always reported as a success. Warnings add context.';

export type Runner = (args: readonly string[], cwd: string, signal: AbortSignal) => Promise<ProcessResult>;

/** The `guardtrellis` arguments for an action; the policy is always explicit. */
export function hookArgs(action: HookAction, dryRun: boolean): string[] {
  const args = action.kind === 'install'
    ? ['install', 'copilot', '--scope', action.scope, '--policy', action.policy]
    : ['uninstall', 'copilot', '--scope', action.scope];
  if (action.kind === 'install' && action.scope === 'project') {
    args.push('--portable');
  }
  if (dryRun) {
    args.push('--dry-run');
  }
  return args;
}

export interface Preview {
  /** The file the change is for, as the binary names it. */
  path: string;
  /** Its content after the change, or undefined when it would be removed. */
  after?: string;
}

export type Plan =
  | { kind: 'change'; preview: string; target?: Preview }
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

/** The file and its new content from a dry run of one Copilot file, when it reads as one. */
export function parsePreview(preview: string): Preview | undefined {
  const become = /^(.+) would become:\n([\s\S]*)$/.exec(preview.replace(/\r\n/g, '\n'));
  if (become && isAbsolute(become[1] as string)) {
    return { path: become[1] as string, after: (become[2] as string).replace(/\n+$/, '\n') };
  }
  const removed = /^(.+): would be removed \(GuardTrellis created it\)\s*$/.exec(preview);
  if (removed && isAbsolute(removed[1] as string)) {
    return { path: removed[1] as string };
  }
  return undefined;
}

/** Run the dry run and say what it would do. */
export async function plan(run: Runner, action: HookAction, cwd: string, signal: AbortSignal): Promise<Plan> {
  const result = await run(hookArgs(action, true), cwd, signal);
  if (result.exitCode !== 0) {
    return { kind: 'refused', message: shortMessage(result.stderr) };
  }
  const preview = text(result.stdout);
  if (preview.trim() === '') {
    return { kind: 'refused', message: '' };
  }
  const lines = preview.trim().split('\n');
  if (lines.every(line => line.endsWith(': no change'))) {
    return { kind: 'unchanged', preview };
  }
  return { kind: 'change', preview, target: parsePreview(preview) };
}

/** A project change must stay inside the folder the user picked (a repository root). */
export function insideFolder(target: Preview | undefined, folder: string, platform: NodeJS.Platform = process.platform): boolean {
  return target !== undefined && containsPath(folder, target.path, platform);
}

export type Applied = { ok: true; message: string } | { ok: false; message: string; changed?: boolean };

/**
 * Apply what the user saw: dry-run again, and act only if the preview is unchanged, so a
 * file edited in the meantime is never overwritten with a plan the user did not review.
 */
export async function apply(run: Runner, action: HookAction, cwd: string, reviewed: string, signal: AbortSignal): Promise<Applied> {
  const again = await plan(run, action, cwd, signal);
  if (again.kind === 'refused') {
    return { ok: false, message: again.message };
  }
  if (again.preview !== reviewed) {
    return { ok: false, message: '', changed: true };
  }
  const result = await run(hookArgs(action, false), cwd, signal);
  if (result.exitCode !== 0) {
    return { ok: false, message: shortMessage(result.stderr) };
  }
  return { ok: true, message: shortMessage(result.stdout) };
}

// Keys of a Copilot hook file GuardTrellis writes; any other value is the user's own.
const SHOWN_KEYS: ReadonlySet<string> = new Set([
  'version', 'hooks', 'type', 'bash', 'powershell', 'command', 'timeoutSec', 'timeout', 'matcher', 'cwd',
]);
const HIDDEN = '<hidden by GuardTrellis>';

/**
 * The hook file as the diff's "now" pane shows it: values GuardTrellis did not write (an
 * `env` value, a key of the user's own) are hidden, since other extensions can read that
 * document. Not JSON: nothing is shown.
 */
export function maskHookFile(text: string): string {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return text.trim() === '' ? '' : `${HIDDEN} (not JSON)\n`;
  }
  const walk = (value: unknown, parent: string): unknown => {
    if (Array.isArray(value)) {
      return value.map(item => walk(item, parent));
    }
    if (value === null || typeof value !== 'object') {
      return value;
    }
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (parent === 'hooks') {
        out[key] = walk(item, 'event');  // an event name: its entries
      } else if (key === 'env' && item !== null && typeof item === 'object' && !Array.isArray(item)) {
        out[key] = Object.fromEntries(Object.keys(item).map(name => [name, HIDDEN]));
      } else {
        out[key] = SHOWN_KEYS.has(key) ? walk(item, key) : HIDDEN;
      }
    }
    return out;
  };
  return `${JSON.stringify(walk(data, ''), null, 2)}\n`;
}
