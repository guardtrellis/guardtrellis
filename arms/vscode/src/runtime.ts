import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { tmpdir } from 'node:os';
import { isAbsolute } from 'node:path';
import type { Readable } from 'node:stream';

export const MAX_TEXT_BYTES = 400_000;
export const MAX_TEXT_CHARACTERS = 100_000;
export const SDK_VERSION = '0.2.1';
const CHECK_TIMEOUT_MS = 10_000;

type CheckErrorCode = 'invalid-runtime-path' | 'runtime-unavailable' | 'incompatible-runtime'
  | 'invalid-input' | 'input-too-large' | 'cancelled' | 'timeout' | 'invalid-response'
  | 'runtime-failure' | 'invalid-policy-configuration';

export class CheckError extends Error {
  constructor(readonly code: CheckErrorCode) {
    super(code);
    this.name = 'CheckError';
  }
}

export type JsonObject = Record<string, unknown>;
export type FindingSpan = { start: number; end: number };

export function objectWithKeys(value: unknown, keys: readonly string[]): value is JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

export function decodeUtf8(bytes: Uint8Array): string {
  try {
    // Keep any BOM visible to the protocol parser.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new CheckError('invalid-response');
  }
}

export function matchesRedaction(text: string, input: string, findings: FindingSpan[]): boolean {
  // Offsets use UTF-16. Overlapping findings share one SDK placeholder.
  const spans = [...findings].sort((a, b) => a.start - b.start);
  const parts: string[] = [];
  let offset = 0;
  for (const { start, end } of spans) {
    if (start < offset) {
      offset = Math.max(offset, end);
      continue;
    }
    parts.push(input.slice(offset, start), '[PII]');
    offset = end;
  }
  parts.push(input.slice(offset));
  return text === parts.join('');
}

export function validateText(text: string): void {
  if (text.length > MAX_TEXT_CHARACTERS * 2 || Buffer.byteLength(text) > MAX_TEXT_BYTES) {
    throw new CheckError('input-too-large');
  }
  if (text.length === 0 || /[\uD800-\uDFFF]/u.test(text)) {
    throw new CheckError('invalid-input');
  }
  let characters = 0;
  for (const character of text) {
    characters += 1;
    if (characters > MAX_TEXT_CHARACTERS) {
      throw new CheckError('input-too-large');
    }
  }
}

interface RuntimeResponse {
  stdout: Uint8Array;
  stderr: Uint8Array;
  exitCode: number;
}

export async function runRuntime(
  pythonPath: string, args: string[], input: string, signal: AbortSignal,
  limits: { stdout: number; stderr: number },
): Promise<RuntimeResponse> {
  if (signal.aborted) {
    throw new CheckError('cancelled');
  }
  if (!isAbsolute(pythonPath) || pythonPath.includes('\0')
    || (process.platform === 'win32' && !/^[a-z]:[\\/]/i.test(pythonPath))) {
    throw new CheckError('invalid-runtime-path');
  }

  return new Promise((resolve, reject) => {
    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(pythonPath, args, {
        cwd: tmpdir(),
        env: process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot } : {},
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
    } catch {
      reject(new CheckError('runtime-unavailable'));
      return;
    }

    let settled = false;
    let inputFailed = false;
    const abort = () => fail('cancelled');
    const timer = setTimeout(() => fail('timeout'), CHECK_TIMEOUT_MS);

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
      stream.on('error', () => fail('runtime-failure'));
      return () => Buffer.concat(chunks, size);
    }

    const checkedBytes = capture(child.stdout, limits.stdout);
    const reportBytes = capture(child.stderr, limits.stderr);
    child.stdin.on('error', () => { inputFailed = true; });
    child.on('error', () => fail('runtime-unavailable'));
    child.on('close', (exitCode: number | null) => {
      if (settled) {
        return;
      }
      cleanUp();
      if (exitCode === null) {
        reject(new CheckError('runtime-failure'));
        return;
      }
      try {
        if (inputFailed) {
          throw new CheckError('runtime-failure');
        }
        resolve({ stdout: checkedBytes(), stderr: reportBytes(), exitCode });
      } catch (error) {
        reject(error instanceof CheckError ? error : new CheckError('runtime-failure'));
      }
    });
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) {
      abort();
      return;
    }
    child.stdin.end(input, 'utf8');
  });
}
