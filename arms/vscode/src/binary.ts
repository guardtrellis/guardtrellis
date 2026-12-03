// Where the extension finds the `guardtrellis` binary, in this order:
//   1. the binary bundled in the platform VSIX, at <extension>/bin/guardtrellis/guardtrellis[.exe]
//      (packaging/targets.toml, [vsix] binary_dir, which packaging/vsix/build_platform_vsix.py
//      fills);
//   2. an absolute path the user set in User Settings (guardtrellis.binaryPath);
//   3. otherwise a CheckError('binary-missing'), which the UI turns into install instructions.
// It never searches PATH, the workspace or a relative path: a repository could plant a fake
// binary there. A configured path inside an open workspace folder is refused for that reason
// (a workspace folder that holds the home folder itself, such as ~ or /, does not count).
//
// The bundled binary is checked against its build: the platform build records the SHA-256 of
// the build manifest (guardtrellis-manifest.json next to the executable, which lists every
// file of the one-folder build with its SHA-256) in <extension>/guardtrellis-binary.json;
// without that file the bundled binary is not used. The extension checks the manifest and
// the executable itself, and the binary's own `self-install --check` checks every other file
// against the manifest (the SDK's one implementation), before the binary is used.
import { createHash } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { access, lstat, readFile, realpath, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import * as nodePath from 'node:path';
import { PROTOCOL_VERSION } from './protocol.generated';
import { CheckError, childEnvironment, decodeUtf8, runProcess } from './process';

export const BUNDLED_BINARY_DIR = ['bin', 'guardtrellis'] as const;
export const BUNDLED_MANIFEST = 'guardtrellis-binary.json';
export const BUILD_MANIFEST = 'guardtrellis-manifest.json';
const MAX_BUILD_MANIFEST_BYTES = 16 * 1024 * 1024;
export const VERSION_TIMEOUT_MS = 10_000;

export type BinarySource = 'bundled' | 'configured';

export interface ResolvedBinary {
  path: string;
  source: BinarySource;
  /** The SHA-256 of the bundled build's manifest; the client checks the build against it. */
  manifestSha256?: string;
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
  home?: string;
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
    // The executable itself: Windows would run "x.com" or "x.exe" for a name without one.
    return /^[a-z]:[\\/]/i.test(value) && /\.exe$/i.test(value);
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

/** The SHA-256 of the bundled build's manifest, from <extension>/guardtrellis-binary.json. */
export async function bundledDigest(extensionPath: string, platform: NodeJS.Platform = process.platform): Promise<string> {
  try {
    const file = pathApi(platform).join(extensionPath, BUNDLED_MANIFEST);
    const info = await lstat(file);
    if (!info.isFile() || info.size > 4096) {
      throw new Error('not a record');
    }
    const record = JSON.parse(await readFile(file, 'utf8')) as { manifest_sha256?: unknown };
    if (typeof record.manifest_sha256 === 'string' && /^[0-9a-f]{64}$/.test(record.manifest_sha256)) {
      return record.manifest_sha256;
    }
  } catch {
    // Missing or malformed: the bundled binary cannot be verified.
  }
  throw new CheckError('binary-unverified');
}

/**
 * The bundled build's manifest has the recorded SHA-256 and lists the executable with its
 * SHA-256. The rest of the build is checked by the binary (`self-install --check`).
 */
export async function verifyBuildManifest(executable: string, manifestSha256: string): Promise<void> {
  const manifest = nodePath.join(nodePath.dirname(executable), BUILD_MANIFEST);
  try {
    const info = await lstat(manifest);
    if (!info.isFile() || info.size > MAX_BUILD_MANIFEST_BYTES) {
      throw new Error('not a manifest');
    }
    const raw = await readFile(manifest);
    if (createHash('sha256').update(raw).digest('hex') !== manifestSha256) {
      throw new Error('another manifest');
    }
    const data = JSON.parse(raw.toString('utf8')) as { files?: unknown };
    const name = nodePath.basename(executable);
    const entry = Array.isArray(data.files)
      ? (data.files as { path?: unknown; sha256?: unknown }[]).find(item => item?.path === name)
      : undefined;
    if (typeof entry?.sha256 !== 'string' || await sha256File(executable) !== entry.sha256) {
      throw new Error('another executable');
    }
  } catch {
    throw new CheckError('binary-unverified');
  }
}

export function sha256File(path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    createReadStream(path).on('error', reject).on('data', chunk => hash.update(chunk)).on('end', () => resolve(hash.digest('hex')));
  });
}

/** Whether a workspace folder holds the home folder itself (~ or /): it plants nothing. */
function holdsHome(folder: string, home: string, platform: NodeJS.Platform): boolean {
  return containsPath(folder, home, platform);
}

export async function resolveBinary(input: LookupInput): Promise<ResolvedBinary> {
  const platform = input.platform ?? process.platform;
  const bundled = bundledBinaryPath(input.extensionPath, platform);
  if (await exists(bundled)) {
    if (!(await executableFile(bundled, platform))) {
      throw new CheckError('binary-unavailable');
    }
    return { path: bundled, source: 'bundled', manifestSha256: await bundledDigest(input.extensionPath, platform) };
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
  const home = input.home ?? homedir();
  for (const folder of input.workspaceFolders) {
    if (holdsHome(folder, home, platform)) {
      continue;
    }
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
