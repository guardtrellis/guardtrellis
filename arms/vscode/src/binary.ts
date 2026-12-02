// Where the extension finds the `guardtrellis` binary, in this order:
//   1. the binary bundled in the platform VSIX, at <extension>/bin/guardtrellis/guardtrellis[.exe]
//      (packaging/targets.toml, [vsix] binary_dir, which packaging/vsix/build_platform_vsix.py
//      fills);
//   2. an absolute path the user set in User Settings (guardtrellis.binaryPath);
//   3. otherwise a CheckError('binary-missing'), which the UI turns into install instructions.
// It never searches PATH, the workspace or a relative path: a repository could plant a fake
// binary there. A configured path inside an open workspace folder is refused for that reason.
import { constants } from 'node:fs';
import { access, lstat, realpath, stat } from 'node:fs/promises';
import * as nodePath from 'node:path';
import { PROTOCOL_VERSION } from './protocol.generated';
import { CheckError, childEnvironment, decodeUtf8, runProcess } from './process';

export const BUNDLED_BINARY_DIR = ['bin', 'guardtrellis'] as const;
export const VERSION_TIMEOUT_MS = 10_000;

export type BinarySource = 'bundled' | 'configured';

export interface ResolvedBinary {
  path: string;
  source: BinarySource;
}

export interface BinaryInfo extends ResolvedBinary {
  version: string;
}

export interface LookupInput {
  extensionPath: string;
  /** The User Settings value of guardtrellis.binaryPath (never a workspace value). */
  configuredPath: unknown;
  workspaceFolders: readonly string[];
  platform?: NodeJS.Platform;
}

function pathApi(platform: NodeJS.Platform): typeof nodePath.posix {
  return platform === 'win32' ? nodePath.win32 : nodePath.posix;
}

export function executableName(platform: NodeJS.Platform = process.platform): string {
  return platform === 'win32' ? 'guardtrellis.exe' : 'guardtrellis';
}

export function bundledBinaryPath(extensionPath: string, platform: NodeJS.Platform = process.platform): string {
  return pathApi(platform).join(extensionPath, ...BUNDLED_BINARY_DIR, executableName(platform));
}

/** An absolute local path: on Windows a drive-letter path (no UNC share, no device path). */
export function acceptablePath(value: unknown, platform: NodeJS.Platform = process.platform): value is string {
  if (typeof value !== 'string' || value === '' || value.includes('\0') || value !== value.trim()) {
    return false;
  }
  if (platform === 'win32') {
    return /^[a-z]:[\\/]/i.test(value);
  }
  return nodePath.posix.isAbsolute(value);
}

export function containsPath(directory: string, candidate: string, platform: NodeJS.Platform = process.platform): boolean {
  const api = pathApi(platform);
  const fold = (value: string) => (platform === 'win32' || platform === 'darwin' ? value.toLowerCase() : value);
  const child = api.relative(fold(directory), fold(candidate));
  return child === '' || (child !== '..' && !child.startsWith(`..${api.sep}`) && !api.isAbsolute(child));
}

async function executableFile(path: string, platform: NodeJS.Platform): Promise<boolean> {
  try {
    const info = await lstat(path);
    if (!info.isFile()) {
      return false;
    }
    if (platform !== 'win32') {
      await access(path, constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

async function exists(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch {
    return false;
  }
}

export async function resolveBinary(input: LookupInput): Promise<ResolvedBinary> {
  const platform = input.platform ?? process.platform;
  const bundled = bundledBinaryPath(input.extensionPath, platform);
  if (await exists(bundled)) {
    if (!(await executableFile(bundled, platform))) {
      throw new CheckError('binary-unavailable');
    }
    return { path: bundled, source: 'bundled' };
  }

  const configured = input.configuredPath;
  if (configured === undefined || configured === null || configured === '') {
    throw new CheckError('binary-missing');
  }
  if (!acceptablePath(configured, platform)) {
    throw new CheckError('invalid-binary-path');
  }
  let canonical: string[];
  try {
    canonical = await Promise.all([realpath(configured), realpath(pathApi(platform).dirname(configured))]);
  } catch {
    throw new CheckError('binary-unavailable');
  }
  for (const folder of input.workspaceFolders) {
    const canonicalFolder = await realpath(folder).catch(() => folder);
    if (containsPath(folder, configured, platform)
      || canonical.some(path => containsPath(canonicalFolder, path, platform))) {
      throw new CheckError('invalid-binary-path');
    }
  }
  if (!(await stat(configured).then(info => info.isFile(), () => false))
    || !(await executableFile(canonical[0] as string, platform))) {
    throw new CheckError('binary-unavailable');
  }
  return { path: configured, source: 'configured' };
}

/**
 * `guardtrellis version --json` (docs/spec/hook-cli.md): the binary's version, refused with
 * CheckError('incompatible-binary') unless its `protocols` lists the one this extension speaks.
 */
export async function probeVersion(binary: string, cwd: string, signal: AbortSignal): Promise<string> {
  const result = await runProcess(binary, ['version', '--json'], {
    input: '', cwd, env: childEnvironment(), timeoutMs: VERSION_TIMEOUT_MS,
    limits: { stdout: 64 * 1024, stderr: 64 * 1024 }, signal,
  });
  if (result.exitCode !== 0) {
    throw new CheckError('incompatible-binary');
  }
  let info: unknown;
  try {
    info = JSON.parse(decodeUtf8(result.stdout));
  } catch {
    throw new CheckError('incompatible-binary');
  }
  const record = info as { version?: unknown; protocols?: unknown } | null;
  if (record === null || typeof record !== 'object' || typeof record.version !== 'string'
    || !/^[0-9A-Za-z.+-]{1,64}$/.test(record.version)
    || !Array.isArray(record.protocols) || !record.protocols.includes(PROTOCOL_VERSION)) {
    throw new CheckError('incompatible-binary');
  }
  return record.version;
}
