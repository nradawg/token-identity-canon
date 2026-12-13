/**
 * Finds compact JWS strings inside the JSON an agent setup actually holds:
 * provider message arrays, tool call arguments, whole requests, JSONL exports.
 *
 * Nothing here knows a provider schema. Every string in the value is searched,
 * which covers Anthropic `tool_use` input and `tool_result` content, OpenAI
 * `tool_calls[].function.arguments` (a JSON string, searched as text), system
 * prompts and headers alike, and keeps working when a provider adds a field.
 *
 * A finding never carries the token. It carries the identity ids, which are
 * hashes, so a finding is safe to log and a redacted transcript still lets
 * two sightings of one credential be matched up.
 */

import { canonicalSpelling, canonicalizeToken, type CanonicalizeOptions } from './canonical.js';
import { isTokenIdentityError, type TokenIdentityErrorCode } from './errors.js';
import { tokenIdentity, type TokenIdentity } from './identity.js';

export interface TokenFinding {
  /** Where the string sits, for example `messages[1].content[0].input.auth`. */
  readonly path: string;
  /** Offsets of the token within that string. */
  readonly start: number;
  readonly end: number;
  /** True when the token was spelled canonically as found. */
  readonly canonical: boolean;
  /** Present whenever the credential could be named, repaired spellings included. */
  readonly id?: string;
  readonly signingInputId?: string;
  readonly alg?: string;
  readonly kid?: string;
  /** Why the string as found was refused. Absent for a canonical token. */
  readonly errorCode?: TokenIdentityErrorCode;
}

export interface JsonlTokenFinding extends TokenFinding {
  /** One based line number in the JSONL text. */
  readonly line: number;
}

export interface Redaction<T> {
  readonly value: T;
  readonly findings: readonly TokenFinding[];
}

/**
 * A JWS header is a JSON object, so its segment starts `eyJ`. The character
 * class is wider than base64url on purpose: padded and standard alphabet
 * spellings are the same credential and must not slip past a scan.
 */
const CANDIDATE = /eyJ[A-Za-z0-9_+/-]*={0,2}\.[A-Za-z0-9_+/-]*={0,2}\.[A-Za-z0-9_+/-]*={0,2}/g;

function describe(candidate: string, options: CanonicalizeOptions): Omit<TokenFinding, 'path' | 'start' | 'end'> {
  const named = (identity: TokenIdentity) => ({
    id: identity.id,
    signingInputId: identity.signingInputId,
    alg: identity.alg,
    ...(identity.kid === undefined ? {} : { kid: identity.kid }),
  });
  try {
    return { canonical: true, ...named(tokenIdentity(canonicalizeToken(candidate, options), options)) };
  } catch (error) {
    if (!isTokenIdentityError(error)) throw error;
    try {
      const repaired = canonicalSpelling(candidate, options);
      return { canonical: false, ...named(tokenIdentity(repaired.token, options)), errorCode: error.code };
    } catch (repairError) {
      if (!isTokenIdentityError(repairError)) throw repairError;
      return { canonical: false, errorCode: error.code };
    }
  }
}

function scanString(text: string, path: string, options: CanonicalizeOptions, out: TokenFinding[]): string {
  let redacted = '';
  let last = 0;
  for (const match of text.matchAll(CANDIDATE)) {
    const start = match.index ?? 0;
    const end = start + match[0].length;
    const finding: TokenFinding = { path, start, end, ...describe(match[0], options) };
    out.push(finding);
    redacted += text.slice(last, start) + `[jws:${finding.id ?? 'unidentified'}]`;
    last = end;
  }
  return last === 0 ? text : redacted + text.slice(last);
}

function walk(
  value: unknown,
  path: string,
  options: CanonicalizeOptions,
  out: TokenFinding[],
  copies: WeakMap<object, unknown>,
): unknown {
  if (typeof value === 'string') return scanString(value, path, options, out);
  if (value === null || typeof value !== 'object') return value;
  const seen = copies.get(value);
  if (seen !== undefined) return seen;
  if (Array.isArray(value)) {
    const copy: unknown[] = [];
    copies.set(value, copy);
    value.forEach((item, index) => copy.push(walk(item, `${path}[${index}]`, options, out, copies)));
    return copy;
  }
  const prototype = Object.getPrototypeOf(value) as unknown;
  if (prototype !== Object.prototype && prototype !== null) return value;
  const copy: Record<string, unknown> = {};
  copies.set(value, copy);
  for (const [key, item] of Object.entries(value)) {
    copy[key] = walk(item, path === '' ? key : `${path}.${key}`, options, out, copies);
  }
  return copy;
}

/** Lists every compact JWS found in any string of a JSON value. */
export function findTokens(value: unknown, options: CanonicalizeOptions = {}): TokenFinding[] {
  const out: TokenFinding[] = [];
  walk(value, '', options, out, new WeakMap());
  return out;
}

/**
 * Returns a deep copy with every token replaced by `[jws:<id>]`, or by
 * `[jws:unidentified]` when the string could not be named. The input is not
 * modified. Two spellings of one credential redact to the same text.
 */
export function redactTokens<T>(value: T, options: CanonicalizeOptions = {}): Redaction<T> {
  const findings: TokenFinding[] = [];
  const copy = walk(value, '', options, findings, new WeakMap()) as T;
  return { value: copy, findings };
}

/**
 * Scans a JSONL export one line at a time. A line that is not JSON is
 * searched as plain text, so a truncated final line is still covered.
 */
export function findTokensInJsonl(text: string, options: CanonicalizeOptions = {}): JsonlTokenFinding[] {
  const out: JsonlTokenFinding[] = [];
  text.split('\n').forEach((raw, index) => {
    if (raw.trim() === '') return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = raw;
    }
    for (const finding of findTokens(parsed, options)) out.push({ ...finding, line: index + 1 });
  });
  return out;
}
