// The extension's one door to GuardTrellis: find the binary, make sure it speaks protocol 1,
// and run `check --protocol 1` or another `guardtrellis` command. No detection here.
import { stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { probeVersion, type BinaryInfo, type ResolvedBinary } from './binary';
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
}

export class GuardTrellisClient {
  // Each binary is asked for its version once per file identity (path, size, change time).
  private readonly probed = new Map<string, Promise<string>>();

  constructor(private readonly locate: () => Promise<ResolvedBinary>) {}

  async binary(signal: AbortSignal): Promise<BinaryInfo> {
    const resolved = await this.locate();
    let identity: string;
    try {
      const info = await stat(resolved.path);
      identity = `${resolved.path}\0${info.size}\0${info.mtimeMs}\0${info.ctimeMs}`;
    } catch {
      throw new CheckError('binary-unavailable');
    }
    let version = this.probed.get(identity);
    if (!version) {
      // Shared by concurrent callers, so it is not tied to one caller's cancellation; the
      // probe's own timeout bounds it. A failed probe is asked again next time.
      version = probeVersion(resolved.path, tmpdir(), new AbortController().signal);
      this.probed.set(identity, version);
      version.catch(() => this.probed.delete(identity));
    }
    const answer = await version;
    if (signal.aborted) {
      throw new CheckError('cancelled');
    }
    return { ...resolved, version: answer };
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

  /** Run another `guardtrellis` command (install, doctor) with the same binary. */
  async run(args: readonly string[], options: CommandOptions): Promise<ProcessResult> {
    const { path } = await this.binary(options.signal);
    return runProcess(path, args, {
      input: options.input ?? '', cwd: options.cwd, env: childEnvironment(),
      timeoutMs: options.timeoutMs, limits: options.limits, signal: options.signal,
    });
  }
}
