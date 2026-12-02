import {
  CheckError, decodeUtf8, matchesRedaction, objectWithKeys, runRuntime, SDK_VERSION,
  validateText, type FindingSpan,
} from './runtime';

export interface PolicyRequest {
  text: string;
  stage: 'input' | 'output' | 'retrieval' | 'tool';
  profile: 'privacy' | 'secrets' | 'audit' | 'json' | 'tool';
  formattedPhones: boolean;
  connectionStrings: boolean;
  stripeKeys: boolean;
  literals: string[];
  schema?: object;
  toolName?: string;
  allowedToolName?: string;
}

export interface PolicyFinding extends FindingSpan {
  code: string;
}

export type PolicyResult =
  | { action: 'allow' | 'warn' | 'redact'; findings: PolicyFinding[]; text: string }
  | { action: 'block' | 'error'; findings: PolicyFinding[]; text?: never };

const MAX_REQUEST_BYTES = 3_000_000;
const MAX_RESPONSE_BYTES = 1_000_000;
const MAX_FINDINGS = 256;
const textCodes = new Set(['pii_email', 'pii_phone', 'pii_ssn']);
const blockCodes = new Set([
  'secret_github_classic', 'secret_github_fine_grained', 'secret_aws_access_key_id',
  'secret_private_key', 'secret_postgresql_uri', 'secret_mongodb_uri',
  'secret_stripe_secret_test', 'secret_stripe_secret_live', 'secret_stripe_restricted_test',
  'secret_stripe_restricted_live', 'literal_match', 'json_invalid', 'json_duplicate_key',
  'json_non_finite', 'json_too_deep', 'json_object_required', 'json_schema_mismatch',
  'json_schema_work_limit', 'tool_not_allowed', 'runtime_error',
]);
const errorCodes = new Set([
  ...blockCodes, 'invalid_policy', 'output_limit_exceeded', 'text_limit_exceeded',
  'finding_limit_exceeded', 'connection_string_limit_exceeded',
  'connection_string_configuration_error', 'stripe_key_limit_exceeded', 'scanner_error',
]);

function unicodeBoundary(text: string, index: number): boolean {
  const next = text.charCodeAt(index);
  return !(next >= 0xdc00 && next <= 0xdfff);
}

function validFinding(value: unknown, text: string): value is PolicyFinding {
  return objectWithKeys(value, ['code', 'start', 'end'])
    && typeof value.code === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(value.code)
    && typeof value.start === 'number' && Number.isSafeInteger(value.start) && value.start >= 0
    && typeof value.end === 'number' && Number.isSafeInteger(value.end) && value.end <= text.length
    && ((value.start === 0 && value.end === 0) || value.end > value.start)
    && unicodeBoundary(text, value.start) && unicodeBoundary(text, value.end);
}

function parseResult(bytes: Uint8Array, request: PolicyRequest): PolicyResult {
  let packet: unknown;
  try {
    const record = decodeUtf8(bytes);
    packet = JSON.parse(record);
    if (`${JSON.stringify(packet)}\n` !== record) {
      throw new CheckError('invalid-response');
    }
  } catch {
    throw new CheckError('invalid-response');
  }
  const base = ['version', 'sdkVersion', 'action', 'findings'];
  if (!(objectWithKeys(packet, base) || objectWithKeys(packet, [...base, 'text']))
    || packet.version !== 1 || typeof packet.sdkVersion !== 'string'
    || !Array.isArray(packet.findings) || packet.findings.length > MAX_FINDINGS
    || !packet.findings.every(finding => validFinding(finding, request.text))) {
    throw new CheckError('invalid-response');
  }
  if (packet.sdkVersion !== SDK_VERSION) {
    throw new CheckError('incompatible-runtime');
  }
  const { action, findings, text } = packet;
  if (action === 'block' || action === 'error') {
    const allowedCodes = action === 'block' ? blockCodes : errorCodes;
    if (!Object.hasOwn(packet, 'text') && findings.length > 0
      && findings.every(finding => allowedCodes.has(finding.code))) {
      return { action, findings };
    }
  } else if (typeof text === 'string') {
    if (action === 'allow' && findings.length === 0 && text === request.text) {
      return { action, findings, text };
    }
    if (action === 'warn' && request.profile === 'audit' && findings.length > 0 && text === request.text
      && findings.every(finding => finding.code === 'invisible_control' && finding.end > finding.start)) {
      return { action, findings, text };
    }
    if (action === 'redact' && request.profile === 'privacy' && findings.length > 0 && text !== request.text
      && findings.every(finding => textCodes.has(finding.code) && finding.end > finding.start)
      && matchesRedaction(text, request.text, findings)) {
      validateText(text);
      return { action, findings, text };
    }
  }
  throw new CheckError('invalid-response');
}

export async function checkPolicy(
  pythonPath: string, bridgePath: string, request: PolicyRequest, signal: AbortSignal,
): Promise<PolicyResult> {
  if (signal.aborted) {
    throw new CheckError('cancelled');
  }
  validateText(request.text);
  let input: string;
  try {
    input = JSON.stringify(request);
  } catch {
    throw new CheckError('invalid-input');
  }
  if (Buffer.byteLength(input) > MAX_REQUEST_BYTES) {
    throw new CheckError('input-too-large');
  }
  const { stdout, stderr, exitCode } = await runRuntime(
    pythonPath, ['-I', bridgePath], input, signal, { stdout: MAX_RESPONSE_BYTES, stderr: 128 * 1024 },
  );
  if (exitCode !== 0 || stderr.length > 0) {
    const message = decodeUtf8(stderr);
    if (message === 'runtime_unavailable\n') {
      throw new CheckError('runtime-unavailable');
    }
    if (message === 'runtime_incompatible\n') {
      throw new CheckError('incompatible-runtime');
    }
    throw new CheckError('runtime-failure');
  }
  return parseResult(stdout, request);
}
