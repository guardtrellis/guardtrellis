// The extension's one door to GuardTrellis: find the binary, check the bundled one against
// its build manifest, make sure it speaks protocol 1, and run `check --protocol 1` or another
// `guardtrellis` command. No detection here.
import { stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { probeVersion, verifyBuildManifest, type BinaryInfo, type ResolvedBinary } from './binary';
import {
  CHECK_ARGS, CHECK_TIMEOUT_MS, encodeRequest, MAX_RESPONSE_BYTES, MAX_STDERR_BYTES, readExchange,
  type CheckResult, type Request,
} from './protocol';
import { CheckError, childEnvironment, decodeUtf8, runProcess, type ProcessResult } from './process';

export const BUNDLE_CHECK_TIMEOUT_MS = 60_000;

export interface CommandOptions {
  cwd: string;
  signal: AbortSignal;
  timeoutMs: number;
  limits: { stdout: number; stderr: number };
  input?: string;
  /** Pass PATH: only for `doctor`, which looks host CLIs up on it. */
  path?: boolean;
  /** Folders PATH must not reach into (the workspace folders), when path is set. */
  excludeFromPath?: readonly string[];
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
      identity = `${resolved.path}\0${info.size}\0${info.mtimeMs}\0${info.ctimeMs}\0${resolved.manifestSha256 ?? ''}`;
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
    if (resolved.manifestSha256 !== undefined) {
      // The manifest and the executable here; then the binary checks every other file of
      // its build against the manifest (never started before the executable checks out).
      await verifyBuildManifest(resolved.path, resolved.manifestSha256);
      const checked = await runProcess(resolved.path, ['self-install', '--check', '--manifest-sha256', resolved.manifestSha256, '--json'], {
        input: '', cwd: tmpdir(), env: childEnvironment(), timeoutMs: BUNDLE_CHECK_TIMEOUT_MS,
        limits: { stdout: 64 * 1024, stderr: 64 * 1024 }, signal: new AbortController().signal,
      }).catch(() => undefined);
      let answer: { status?: unknown; manifest_sha256?: unknown } | undefined;
      try {
        answer = checked?.exitCode === 0 ? JSON.parse(decodeUtf8(checked.stdout)) : undefined;
      } catch {
        answer = undefined;
      }
      if (answer?.status !== 'intact' || answer.manifest_sha256 !== resolved.manifestSha256) {
        throw new CheckError('binary-unverified');
      }
    }
    return probeVersion(resolved.path, tmpdir(), new AbortController().signal);
  }

  /** `check --protocol 1`, run in `cwd` (a trusted workspace folder, so its project config applies). */
  async check(request: Request, signal: AbortSignal, cwd: string = tmpdir()): Promise<CheckResult> {
    if (signal.aborted) {
      throw new CheckError('cancelled');
    }
    const line = encodeRequest(request);
    const { path } = await this.binary(signal);
    const result = await runProcess(path, CHECK_ARGS, {
      input: line, cwd, env: childEnvironment(), timeoutMs: CHECK_TIMEOUT_MS,
      limits: { stdout: MAX_RESPONSE_BYTES, stderr: MAX_STDERR_BYTES }, signal,
    });
    return readExchange(result, request.text);
  }

  /** Run another `guardtrellis` command (self-install, install, uninstall, doctor). */
  async run(args: readonly string[], options: CommandOptions): Promise<ProcessResult> {
    const { path } = await this.binary(options.signal);
    return runProcess(path, args, {
      input: options.input ?? '', cwd: options.cwd,
      env: childEnvironment(process.env, { path: options.path, exclude: options.excludeFromPath }),
      timeoutMs: options.timeoutMs, limits: options.limits, signal: options.signal,
    });
  }
}
