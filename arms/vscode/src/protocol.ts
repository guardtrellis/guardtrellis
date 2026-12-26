// The client side of editor protocol v1 (docs/spec/protocol-v1.schema.json): one request on
// the binary's stdin, one response line on its stdout. The binary owns every detection and
// policy decision; this module only checks that requests fit the protocol and that responses
// are well formed. Finding codes are passed through as the binary names them, known or not.
import {
  ACTIONS, FINDING_CODE_PATTERN, INCOMPLETE_CODE_PATTERN, LIMITS, PROFILES, PROTOCOL_VERSION, REQUEST_KEYS,
  SDK_VERSION_PATTERN, STAGES, type Action, type Finding, type Request,
} from './protocol.generated';
import { CheckError, decodeUtf8, type ProcessResult } from './process';

export type { Action, Finding, Request } from './protocol.generated';
export { CheckError } from './process';

export const MAX_REQUEST_BYTES = 3_000_000;
// The binary returns the text whole with allow and warn, so its answer may be as large as the
// request, plus the header and up to 256 findings (the SDK's protocol.MAX_RESPONSE_BYTES).
export const MAX_RESPONSE_BYTES = MAX_REQUEST_BYTES + 100_000;
export const MAX_STDERR_BYTES = 128 * 1024;
export const CHECK_TIMEOUT_MS = 10_000;
export const CHECK_ARGS = ['check', '--protocol', String(PROTOCOL_VERSION)] as const;

export type AcceptedAction = 'allow' | 'warn' | 'redact';
export type CheckResult =
  | { action: AcceptedAction; findings: Finding[]; text: string; sdkVersion: string }
  | { action: 'block' | 'error'; findings: Finding[]; text?: never; sdkVersion: string };

const codePattern = new RegExp(FINDING_CODE_PATTERN);
const sdkVersionPattern = new RegExp(SDK_VERSION_PATTERN);
const incompletePattern = new RegExp(INCOMPLETE_CODE_PATTERN);
const accepted: ReadonlySet<Action> = new Set<Action>(['allow', 'warn', 'redact']);

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasLoneSurrogate(text: string): boolean {
  for (let index = 0; index < text.length; index++) {
    const unit = text.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return true;
      }
      index++;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function codePoints(text: string, stopAfter: number): number {
  let count = 0;
  for (const _ of text) {
    count += 1;
    if (count > stopAfter) {
      break;
    }
  }
  return count;
}

/**
 * Text that can go on the wire: non-empty, valid Unicode. Its length is the SDK's to judge:
 * text past the protocol's limit is answered with an error naming the limit, which the
 * extension shows (the arm neither splits nor trims a document).
 */
export function validateText(text: string): void {
  if (text.length === 0 || hasLoneSurrogate(text)) {
    throw new CheckError('invalid-input');
  }
}

/**
 * Past editor protocol v1's text limit the binary answers an error naming it: more than
 * 100,000 characters (code points, as the SDK counts them). Each is at most 4 UTF-8 bytes, so
 * text within it is also within the protocol's 400,000 bytes.
 */
export function overTextLimit(text: string): boolean {
  return codePoints(text, LIMITS.textMaxLength) > LIMITS.textMaxLength;
}

function validName(value: unknown): boolean {
  if (value === undefined) {
    return true;
  }
  if (typeof value !== 'string') {
    return false;
  }
  const length = codePoints(value, LIMITS.toolNameMaxLength);
  return length >= LIMITS.toolNameMinLength && length <= LIMITS.toolNameMaxLength;
}

/** The request as it goes on the wire: one JSON line, checked against the schema's shape. */
export function encodeRequest(request: Request): string {
  validateText(request.text);
  const record = request as unknown as Record<string, unknown>;
  if (!Object.keys(record).every(key => (REQUEST_KEYS as readonly string[]).includes(key))
    || !(STAGES as readonly string[]).includes(request.stage)
    || !(PROFILES as readonly string[]).includes(request.profile)
    || typeof request.formattedPhones !== 'boolean' || typeof request.connectionStrings !== 'boolean'
    || typeof request.stripeKeys !== 'boolean'
    || !Array.isArray(request.literals) || request.literals.length > LIMITS.literalsMaxItems
    || !request.literals.every(literal => typeof literal === 'string'
      && codePoints(literal, LIMITS.literalMaxLength) >= LIMITS.literalMinLength
      && codePoints(literal, LIMITS.literalMaxLength) <= LIMITS.literalMaxLength
      && !hasLoneSurrogate(literal))
    || (request.schema !== undefined && !isObject(request.schema))
    || !validName(request.toolName) || !validName(request.allowedToolName)
    || (request.automatic !== undefined && typeof request.automatic !== 'boolean')) {
    throw new CheckError('invalid-policy-configuration');
  }
  let line: string;
  try {
    line = JSON.stringify(request);
  } catch {
    throw new CheckError('invalid-input');
  }
  if (Buffer.byteLength(line, 'utf8') > MAX_REQUEST_BYTES) {
    throw new CheckError('input-too-large');
  }
  return line;
}

// An offset VS Code can use: inside the text and never between the halves of a surrogate pair.
function utf16Boundary(text: string, offset: number): boolean {
  if (offset === 0 || offset === text.length) {
    return true;
  }
  const next = text.charCodeAt(offset);
  return !(next >= 0xdc00 && next <= 0xdfff);
}

function parseFinding(value: unknown, requestText: string): Finding {
  if (!isObject(value)) {
    throw new CheckError('invalid-response');
  }
  const { code, start, end } = value;
  if (typeof code !== 'string' || !codePattern.test(code)
    || typeof start !== 'number' || !Number.isSafeInteger(start)
    || typeof end !== 'number' || !Number.isSafeInteger(end)
    || start < 0 || end < start || end > requestText.length
    || !utf16Boundary(requestText, start) || !utf16Boundary(requestText, end)) {
    throw new CheckError('invalid-response');
  }
  return { code, start, end };
}

/**
 * Read one response line. Unknown keys and unknown finding codes are tolerated; a wrong
 * protocol version, an unknown action, a malformed finding, offsets that do not fit the
 * request text, text with a non-accepted action, or an accepted action without bounded text
 * or with a code that says the check was incomplete, are not.
 */
export function parseResponse(bytes: Uint8Array, requestText: string): CheckResult {
  const record = decodeUtf8(bytes);
  if (!record.endsWith('\n') || record.indexOf('\n') !== record.length - 1) {
    throw new CheckError('invalid-response');
  }
  let packet: unknown;
  try {
    packet = JSON.parse(record);
  } catch {
    throw new CheckError('invalid-response');
  }
  // The binary writes what JSON.stringify writes; anything else (duplicate keys, other
  // spacing, escapes) is not the binary's answer.
  if (`${JSON.stringify(packet)}\n` !== record || !isObject(packet)) {
    throw new CheckError('invalid-response');
  }
  const { version, sdkVersion, action, findings, text } = packet;
  if (version !== PROTOCOL_VERSION || typeof sdkVersion !== 'string' || !sdkVersionPattern.test(sdkVersion)
    || typeof action !== 'string' || !(ACTIONS as readonly string[]).includes(action)
    || !Array.isArray(findings) || findings.length > LIMITS.findingsMaxItems) {
    throw new CheckError('invalid-response');
  }
  const parsed = findings.map(finding => parseFinding(finding, requestText));
  const known = action as Action;
  if (accepted.has(known)) {
    if (typeof text !== 'string' || codePoints(text, LIMITS.responseTextMaxLength) > LIMITS.responseTextMaxLength
      || parsed.some(finding => incompletePattern.test(finding.code))) {
      throw new CheckError('invalid-response');
    }
    return { action: known as AcceptedAction, findings: parsed, text, sdkVersion };
  }
  if (Object.hasOwn(packet, 'text')) {
    throw new CheckError('invalid-response');
  }
  return { action: known as 'block' | 'error', findings: parsed, sdkVersion };
}

/**
 * Interpret the finished `check --protocol 1` process. Exit 0 carries a response. Exit 2 with
 * a response is the binary refusing the command (an `error` action naming why); exit 2
 * without one means it rejected the request. Anything else is a failure. Diagnostics on
 * stderr are never shown: they are not needed and are not ours to echo.
 */
export function readExchange(result: ProcessResult, requestText: string): CheckResult {
  if (result.exitCode === 0) {
    return parseResponse(result.stdout, requestText);
  }
  if (result.exitCode === 2 && result.stdout.length > 0) {
    const response = parseResponse(result.stdout, requestText);
    if (response.action !== 'error') {
      throw new CheckError('invalid-response');
    }
    return response;
  }
  throw new CheckError('binary-failure');
}
