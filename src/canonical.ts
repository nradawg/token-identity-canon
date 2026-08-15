/**
 * Compact JWS structure, and the decision to refuse rather than normalise.
 *
 * The tempting design is a function that takes any spelling of a token and
 * returns the canonical one, used everywhere including the authentication
 * gate. That design has a hole in it.
 *
 * A JWS signature is computed over the ASCII of `header . payload`, the
 * segment strings themselves and not their decoded bytes. So respelling the
 * signature segment leaves the signing input untouched and the token still
 * verifies, while respelling the header or the payload changes the signing
 * input and the token stops verifying even though the decoded header and
 * payload are byte for byte identical.
 *
 * Now suppose the gate normalised. An attacker takes someone else's token,
 * flips four unused bits in the header segment, and presents it. It will not
 * authenticate. But it normalises to the victim's canonical token, so any
 * flow that says "revoke whatever was just presented" revokes a credential
 * the attacker never held. Normalising at the gate turns a string that could
 * not authenticate into a name for one that can.
 *
 * So `canonicalizeToken` accepts only tokens that are already canonical and
 * refuses everything else. Repair exists in `canonicalSpelling`, documented
 * for migrating a store that was keyed on raw strings, and it is the wrong
 * tool at a gate.
 */

import {
  TokenIdentityError,
  describeValue,
  messages,
  type SegmentName,
} from './errors.js';
import {
  ALPHABET,
  isSkippable,
  readSegmentStrict,
  slackBitsForLength,
  valueOfCharacter,
} from './base64url.js';

export interface CanonicalizeOptions {
  /**
   * Accept an empty payload segment as a detached payload JWS (RFC 7797).
   *
   * Off by default because an empty payload and a payload lost in transit
   * are the same string, and the identity of a detached token names only its
   * header and signature.
   */
  readonly allowDetachedPayload?: boolean;
}

export interface CanonicalSegment {
  readonly name: SegmentName;
  /** The canonical spelling, which for an accepted token equals the input. */
  readonly text: string;
  readonly bytes: Uint8Array;
}

export interface HeaderParameters {
  /** Required by RFC 7515, so a token without it is refused. */
  readonly alg: string;
  readonly kid?: string;
  readonly typ?: string;
  /** Top level member names in the order the header wrote them. */
  readonly names: readonly string[];
}

export interface CanonicalToken {
  readonly canonical: string;
  /** The bytes a verifier signs over: `header . payload` as ASCII. */
  readonly signingInput: string;
  readonly header: CanonicalSegment;
  readonly payload: CanonicalSegment;
  readonly signature: CanonicalSegment;
  readonly parameters: HeaderParameters;
  readonly detachedPayload: boolean;
}

const SEGMENT_NAMES: readonly SegmentName[] = ['header', 'payload', 'signature'];

/**
 * Accepts a compact JWS only in its canonical spelling, and returns its parts.
 *
 * Throws `TokenIdentityError` for every other string, including strings that
 * a lenient decoder would happily turn into exactly these bytes. That is the
 * point: the refusal is the product.
 */
export function canonicalizeToken(
  token: unknown,
  options: CanonicalizeOptions = {},
): CanonicalToken {
  if (typeof token !== 'string') {
    throw new TokenIdentityError('notAString', messages.notAString(describeValue(token)));
  }
  if (token.length === 0) {
    throw new TokenIdentityError('emptyToken', messages.emptyToken());
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new TokenIdentityError(
      'wrongSegmentCount',
      messages.wrongSegmentCount(parts.length),
    );
  }

  const headerText = parts[0] ?? '';
  const payloadText = parts[1] ?? '';
  const signatureText = parts[2] ?? '';
  const offsets = [0, headerText.length + 1, headerText.length + payloadText.length + 2];
  const texts = [headerText, payloadText, signatureText];

  // An empty payload is the only empty segment with a legitimate reading, and
  // even that one has to be asked for. An empty header cannot be JSON and an
  // empty signature is the unsecured JWS, which is not a credential.
  for (let i = 0; i < 3; i++) {
    const name = SEGMENT_NAMES[i] ?? 'header';
    if ((texts[i] ?? '').length > 0) continue;
    if (name === 'payload') {
      if (options.allowDetachedPayload === true) continue;
      throw new TokenIdentityError('emptySegment', messages.detachedPayload(), {
        segment: 'payload',
        position: offsets[1],
      });
    }
    throw new TokenIdentityError('emptySegment', messages.emptySegment(name), {
      segment: name,
      position: offsets[i],
    });
  }

  const segments: CanonicalSegment[] = [];
  for (let i = 0; i < 3; i++) {
    const name = SEGMENT_NAMES[i] ?? 'header';
    const text = texts[i] ?? '';
    const bytes = readSegmentStrict(token, name, text, offsets[i] ?? 0);
    segments.push({ name, text, bytes });
  }

  const header = segments[0] as CanonicalSegment;
  const payload = segments[1] as CanonicalSegment;
  const signature = segments[2] as CanonicalSegment;

  return {
    canonical: token,
    signingInput: `${header.text}.${payload.text}`,
    header,
    payload,
    signature,
    parameters: inspectHeader(header.bytes),
    detachedPayload: payload.text.length === 0,
  };
}

/**
 * Reads the JOSE header, refusing every reading that two parsers could differ on.
 *
 * The payload is deliberately not parsed. RFC 7797 allows a payload to be any
 * octet sequence, so refusing a payload that is not JSON would reject valid
 * credentials, and identity is over bytes in any case. The header is different:
 * it is defined as a JSON object, a verifier has to read `alg` out of it before
 * it can do anything at all, and a header that one parser reads differently
 * from another is a credential whose algorithm is a matter of opinion.
 */
function inspectHeader(bytes: Uint8Array): HeaderParameters {
  let text: string;
  try {
    // fatal rejects invalid UTF-8 instead of substituting U+FFFD. The
    // substituting behaviour would map many distinct byte strings onto one
    // parsed header, which is the same aliasing problem one layer up.
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new TokenIdentityError('headerEncoding', messages.headerEncoding());
  }

  if (text.charCodeAt(0) === 0xfeff) {
    throw new TokenIdentityError('headerByteOrderMark', messages.headerByteOrderMark());
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'unparseable';
    throw new TokenIdentityError('headerJson', messages.headerJson(detail));
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new TokenIdentityError('headerShape', messages.headerShape(describeValue(parsed)));
  }

  const names = topLevelKeys(text);
  const seen = new Set<string>();
  for (const name of names) {
    if (seen.has(name)) {
      throw new TokenIdentityError('duplicateHeaderKey', messages.duplicateHeaderKey(name));
    }
    seen.add(name);
  }

  const record = parsed as Record<string, unknown>;
  if (!('alg' in record)) {
    throw new TokenIdentityError('missingAlg', messages.missingAlg());
  }
  const alg = requireStringMember(record, 'alg');
  const parameters: { alg: string; kid?: string; typ?: string; names: readonly string[] } = {
    alg,
    names,
  };
  if ('kid' in record) parameters.kid = requireStringMember(record, 'kid');
  if ('typ' in record) parameters.typ = requireStringMember(record, 'typ');
  return parameters;
}

function requireStringMember(record: Record<string, unknown>, name: string): string {
  const value = record[name];
  if (typeof value !== 'string') {
    throw new TokenIdentityError('headerShape', messages.memberType(name, describeValue(value)));
  }
  return value;
}

/**
 * Top level member names in source order, including any written twice.
 *
 * JSON.parse cannot answer this: it has already collapsed a repeated member
 * to whichever occurrence its own rule prefers. Since the text has already
 * parsed, this scanner can assume well formed JSON and only has to track
 * string boundaries and nesting depth.
 */
function topLevelKeys(json: string): string[] {
  const keys: string[] = [];
  let depth = 0;
  let i = 0;
  while (i < json.length) {
    const character = json.charAt(i);
    if (character === '"') {
      const start = i;
      i++;
      while (i < json.length) {
        const c = json.charAt(i);
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === '"') break;
        i++;
      }
      const raw = json.slice(start, i + 1);
      i++;
      let j = i;
      while (j < json.length && isJsonSpace(json.charCodeAt(j))) j++;
      if (depth === 1 && json.charAt(j) === ':') keys.push(JSON.parse(raw) as string);
      continue;
    }
    if (character === '{' || character === '[') depth++;
    else if (character === '}' || character === ']') depth--;
    i++;
  }
  return keys;
}

function isJsonSpace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

export interface SpellingRepair {
  readonly canonical: string;
  /** One sentence per repair applied, in the order they were applied. */
  readonly changes: readonly string[];
  readonly token: CanonicalToken;
}

/**
 * Rewrites a non-canonical spelling into the canonical one, for migration only.
 *
 * Use this to re-key a revocation set, an audit index or a rate limit store
 * that was built on raw token strings. Do not use it at an authentication
 * gate: see the note at the top of this file for why normalising there lets
 * a string that cannot authenticate name a credential that can.
 *
 * Every repair here removes something a lenient decoder was going to discard,
 * so the decoded bytes are unchanged by construction. Anything that would
 * change the bytes is refused rather than repaired.
 */
export function canonicalSpelling(
  token: unknown,
  options: CanonicalizeOptions = {},
): SpellingRepair {
  if (typeof token !== 'string') {
    throw new TokenIdentityError('notAString', messages.notAString(describeValue(token)));
  }

  const changes: string[] = [];
  let working = token;

  let stripped = '';
  for (const character of working) {
    if (isSkippable(character.codePointAt(0) ?? 0)) continue;
    stripped += character;
  }
  if (stripped !== working) {
    changes.push(
      `Removed ${working.length - stripped.length} whitespace or invisible characters, which a lenient decoder skips.`,
    );
    working = stripped;
  }

  const parts = working.split('.');
  if (parts.length !== 3) {
    throw new TokenIdentityError(
      'wrongSegmentCount',
      messages.wrongSegmentCount(parts.length),
    );
  }

  const repaired: string[] = [];
  for (let i = 0; i < 3; i++) {
    const name = SEGMENT_NAMES[i] ?? 'header';
    repaired.push(repairSegment(name, parts[i] ?? '', changes));
  }

  const canonical = repaired.join('.');
  // Re-run the strict reader over the result. If a repair were ever wrong the
  // strict pass is what catches it, rather than the caller discovering later
  // that their migrated store is keyed on a string no verifier accepts.
  const parsed = canonicalizeToken(canonical, options);
  return { canonical, changes, token: parsed };
}

function repairSegment(name: SegmentName, input: string, changes: string[]): string {
  let text = input;

  const swapped = text.replace(/\+/g, '-').replace(/\//g, '_');
  if (swapped !== text) {
    changes.push(
      `Rewrote the ${name} segment from the standard base64 alphabet to base64url, which decodes to the same bytes.`,
    );
    text = swapped;
  }

  const unpadded = text.replace(/=+$/, '');
  if (unpadded !== text) {
    changes.push(
      `Removed ${text.length - unpadded.length} padding characters from the end of the ${name} segment, which RFC 7515 forbids in the compact serialization.`,
    );
    text = unpadded;
  }
  if (text.includes('=')) {
    throw new TokenIdentityError(
      'padding',
      messages.unrepairable(
        `the ${name} segment has a padding character before its end, and decoders disagree about whether the characters after it are data or ignored.`,
      ),
      { segment: name },
    );
  }

  // The alphabet scan comes before the orphan drop, and the order is the whole
  // difference between repairing and guessing. Node ignores a character outside
  // the alphabet wherever it appears, so dropping a trailing one would look
  // byte preserving here and would be, on Node. Browsers throw on the same
  // string. Repairing to whichever answer this runtime happens to give would
  // put a spelling in the migrated store that another runtime never produces.
  for (let i = 0; i < text.length; i++) {
    if (valueOfCharacter(text.charCodeAt(i)) < 0) {
      throw new TokenIdentityError(
        'illegalCharacter',
        messages.unrepairable(
          `the ${name} segment contains a character at index ${i} that is not in the base64url alphabet, and decoders disagree about whether to skip it or reject the whole string.`,
        ),
        { segment: name, position: i },
      );
    }
  }

  if (text.length % 4 === 1) {
    const dropped = text.slice(0, -1);
    changes.push(
      `Dropped the final character of the ${name} segment, which carried six bits that complete no byte and which Node's decoder discards without reporting.`,
    );
    text = dropped;
  }

  const slack = slackBitsForLength(text.length);
  if (slack > 0 && text.length > 0) {
    const lastIndex = text.length - 1;
    const value = valueOfCharacter(text.charCodeAt(lastIndex));
    const mask = (1 << slack) - 1;
    if ((value & mask) !== 0) {
      const cleared = ALPHABET.charAt(value & ~mask & 0x3f);
      changes.push(
        `Cleared ${slack} unused low bits in the final character of the ${name} segment, replacing '${text.charAt(lastIndex)}' with '${cleared}', which decodes to the same bytes.`,
      );
      text = text.slice(0, lastIndex) + cleared;
    }
  }

  // No round trip check here on purpose. The caller runs the whole repaired
  // token back through the strict reader, which does that check with the real
  // offsets, so verifying it twice would only duplicate the message.
  return text;
}
