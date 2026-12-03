// The extension's one door to GuardTrellis: find the binary, check the bundled one against
// the SHA-256 it was built with, make sure it speaks protocol 1, and run `check --protocol 1`
// or another `guardtrellis` command. No detection here.
import { stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { probeVersion, sha256File, type BinaryInfo, type ResolvedBinary } from './binary';
import {
  CHECK_ARGS, CHECK_TIMEOUT_MS, encodeRequest, MAX_RESPONSE_BYTES, MAX_STDERR_BYTES, readExchange,
  type CheckResult, type Request,
} from './protocol';
import { CheckError, childEnvironment, runProcess, type ProcessResult } from './process';

export interface CommandOptions {
  cwd: string;
  signal: AbortSignal;
  timeoutMs: number;
  limits: { stdout: number; stderr: number };
  input?: string;
  /** Pass PATH: only for `doctor`, which looks host CLIs up on it. */
  path?: boolean;
}

export class GuardTrellisClient {
  // Each binary is verified and asked for its version once per file identity (path, size,
  // change time); a different file is checked again.
  private readonly probed = new Map<string, Promise<string>>();

  constructor(private readonly locate: () => Promise<ResolvedBinary>) {}

  async binary(signal: AbortSignal): Promise<BinaryInfo> {
    const resolved = await this.locate();
    let identity: string;
    try {
      const info = await stat(resolved.path);
      identity = `${resolved.path}\0${info.size}\0${info.mtimeMs}\0${info.ctimeMs}\0${resolved.sha256 ?? ''}`;
    } catch {
      throw new CheckError('binary-unavailable');
    }
    let version = this.probed.get(identity);
    if (!version) {
      // Shared by concurrent callers, so it is not tied to one caller's cancellation; the
      // probe's own timeout bounds it. A failed check is made again next time.
      version = this.verifyAndProbe(resolved);
      this.probed.set(identity, version);
      version.catch(() => this.probed.delete(identity));
    }
    const answer = await version;
    if (signal.aborted) {
      throw new CheckError('cancelled');
    }
    return { ...resolved, version: answer };
  }

  private async verifyAndProbe(resolved: ResolvedBinary): Promise<string> {
    if (resolved.sha256 !== undefined) {
      const actual = await sha256File(resolved.path).catch(() => undefined);
      if (actual !== resolved.sha256) {
        throw new CheckError('binary-unverified');
      }
    }
    return probeVersion(resolved.path, tmpdir(), new AbortController().signal);
  }

  async check(request: Request, signal: AbortSignal): Promise<CheckResult> {
    if (signal.aborted) {
      throw new CheckError('cancelled');
    }
    const line = encodeRequest(request);
    const { path } = await this.binary(signal);
    const result = await runProcess(path, CHECK_ARGS, {
      input: line, cwd: tmpdir(), env: childEnvironment(), timeoutMs: CHECK_TIMEOUT_MS,
      limits: { stdout: MAX_RESPONSE_BYTES, stderr: MAX_STDERR_BYTES }, signal,
    });
    return readExchange(result, request.text);
  }

  /** Run another `guardtrellis` command (self-install, install, uninstall, doctor). */
  async run(args: readonly string[], options: CommandOptions): Promise<ProcessResult> {
    const { path } = await this.binary(options.signal);
    return runProcess(path, args, {
      input: options.input ?? '', cwd: options.cwd, env: childEnvironment(process.env, { path: options.path }),
      timeoutMs: options.timeoutMs, limits: options.limits, signal: options.signal,
    });
  }
}
