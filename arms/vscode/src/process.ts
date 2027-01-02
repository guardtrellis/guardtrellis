import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { delimiter, isAbsolute, relative, resolve, sep } from 'node:path';
import type { Readable } from 'node:stream';

export type CheckErrorCode =
  | 'binary-missing' | 'invalid-binary-path' | 'binary-unavailable' | 'binary-unverified'
  | 'incompatible-binary' | 'invalid-input' | 'input-too-large' | 'cancelled' | 'timeout'
  | 'invalid-response' | 'binary-failure' | 'invalid-policy-configuration';

/** A failed check. Carries a fixed code only: never text, paths or process output. */
export class CheckError extends Error {
  constructor(readonly code: CheckErrorCode) {
    super(code);
    this.name = 'CheckError';
  }
}

export interface ProcessResult {
  stdout: Uint8Array;
  stderr: Uint8Array;
  exitCode: number;
}

export interface ProcessOptions {
  input: string | Uint8Array;
  cwd: string;
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
  limits: { stdout: number; stderr: number };
  signal: AbortSignal;
}

// What the binary may see of the extension host's environment: where the user's home,
// config and temporary folders are, and what Windows needs to start a process. Never
// PYTHON* or GUARDTRELLIS* overrides, and PATH only for `doctor`, which looks host CLIs up
// on a cleaned PATH; `check`, `install` and `self-install` never get it.
const PASSED_ENVIRONMENT = [
  'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'APPDATA', 'LOCALAPPDATA',
  'XDG_CONFIG_HOME', 'XDG_STATE_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME',
  'TMPDIR', 'TEMP', 'TMP', 'SystemRoot', 'SYSTEMROOT', 'windir', 'LANG', 'LC_ALL',
];

export interface EnvironmentOptions {
  /** Pass PATH (only for doctor, which looks host CLIs up on it). */
  path?: boolean;
  /** Folders whose subtree PATH must not reach: the open workspace folders. */
  exclude?: readonly string[];
}

function inside(folder: string, candidate: string): boolean {
  const fold = (value: string) => (process.platform === 'win32' || process.platform === 'darwin' ? value.toLowerCase() : value);
  const child = relative(fold(resolve(folder)), fold(resolve(candidate)));
  return child === '' || (child !== '..' && !child.startsWith(`..${sep}`) && !isAbsolute(child));
}

/**
 * PATH without empty or relative entries, and without any entry inside an excluded folder
 * (an activated .venv/bin or a direnv bin/ in the repository would otherwise be searched).
 */
export function cleanPath(value: string, exclude: readonly string[] = []): string {
  return value.split(delimiter)
    .filter(entry => entry !== '' && isAbsolute(entry) && !exclude.some(folder => inside(folder, entry)))
    .join(delimiter);
}

export function childEnvironment(source: NodeJS.ProcessEnv = process.env, options: EnvironmentOptions = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  const names = options.path ? [...PASSED_ENVIRONMENT, 'PATH', 'Path', 'PATHEXT'] : PASSED_ENVIRONMENT;
  for (const name of names) {
    let value = source[name];
    if (typeof value === 'string' && (name === 'PATH' || name === 'Path')) {
      value = cleanPath(value, options.exclude);
    }
    if (typeof value === 'string' && value !== '' && !value.includes('\0')) {
      env[name] = value;
    }
  }
  return env;
}

/**
 * Run one command without a shell, feed it `input`, and collect bounded output. Rejects with
 * a CheckError when it cannot start, is cancelled, times out or writes past a limit; the
 * process is killed in each case.
 */
export function runProcess(command: string, args: readonly string[], options: ProcessOptions): Promise<ProcessResult> {
  const { signal } = options;
  if (signal.aborted) {
    return Promise.reject(new CheckError('cancelled'));
  }
  return new Promise((resolve, reject) => {
    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(command, [...args], {
        cwd: options.cwd,
        env: options.env,
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
    } catch {
      reject(new CheckError('binary-unavailable'));
      return;
    }

    let settled = false;
    let inputFailed = false;
    const abort = () => fail('cancelled');
    const timer = setTimeout(() => fail('timeout'), options.timeoutMs);

    function cleanUp(): void {
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', abort);
    }

    function fail(code: CheckErrorCode): void {
      if (settled) {
        return;
      }
      cleanUp();
      child.kill('SIGKILL');
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
      reject(new CheckError(code));
    }

    function capture(stream: Readable, limit: number): () => Uint8Array {
      const chunks: Buffer[] = [];
      let size = 0;
      stream.on('data', (chunk: Buffer) => {
        if (settled) {
          return;
        }
        size += chunk.length;
        if (size > limit) {
          fail('invalid-response');
          return;
        }
        chunks.push(chunk);
      });
      stream.on('error', () => fail('binary-failure'));
      return () => Buffer.concat(chunks, size);
    }

    const stdout = capture(child.stdout, options.limits.stdout);
    const stderr = capture(child.stderr, options.limits.stderr);
    // With nothing to send, a failed close only means the child closed stdin first (it exited:
    // darwin reports ENOTCONN, `version --json` reads no input). Its exit and output decide.
    child.stdin.on('error', () => { inputFailed = options.input.length > 0; });
    child.on('error', () => fail('binary-unavailable'));
    child.on('close', (exitCode: number | null) => {
      if (settled) {
        return;
      }
      cleanUp();
      if (exitCode === null || inputFailed) {
        reject(new CheckError('binary-failure'));
        return;
      }
      resolve({ stdout: stdout(), stderr: stderr(), exitCode });
    });
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) {
      abort();
      return;
    }
    child.stdin.end(options.input);
  });
}

export function decodeUtf8(bytes: Uint8Array): string {
  try {
    // Keep any BOM visible to the parser.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new CheckError('invalid-response');
  }
}
