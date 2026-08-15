/**
 * How many strings name this credential, and what they look like.
 *
 * This is the file that makes the problem measurable instead of theoretical.
 * A denylist keyed on the token string is correct only if each credential has
 * exactly one string, and the census below says how far from one it is.
 *
 * Four axes are modelled, all of them measured against Node's decoder:
 *
 *   TRAILING BITS. A segment whose length leaves a remainder of 2 has four
 *   unused low bits in its final character, so sixteen final characters give
 *   the same bytes. A remainder of 3 has two unused bits, so four do. An
 *   ES256 or Ed25519 signature is 64 bytes and 86 characters, remainder 2:
 *   sixteen. An HS256 signature is 32 bytes and 43 characters, remainder 3:
 *   four.
 *
 *   PADDING. The compact serialization forbids '=', and decoders accept it,
 *   including the over-padded form.
 *
 *   ALPHABET. Node decodes '+' and '/' with the same table as '-' and '_', so
 *   every '-' or '_' in a segment doubles the family.
 *
 *   ORPHAN CHARACTER. A segment whose length is already a multiple of four can
 *   have any single character appended: it leaves a six bit remainder that
 *   completes no byte, and the decoder drops it silently. This is the axis
 *   that catches implementations which fixed the trailing bit problem by
 *   masking the last character, because masking does nothing here.
 *
 * Whitespace is a fifth axis and is not counted, because it can be inserted
 * at any position any number of times and the family is unbounded. That is
 * also why the counts here are a floor rather than a total.
 *
 * The distinction the census draws between `total` and `verifying` is the
 * important one. Respelling the signature segment leaves the signing input
 * untouched, so those spellings verify against the same key and a revocation
 * set that misses them is bypassed. Respelling the header or payload changes
 * the signing input, so those spellings do not verify, but they still split an
 * audit trail and a rate limit counter, both of which key on the string long
 * before anything checks a signature.
 */

import { ALPHABET, slackBitsForLength, valueOfCharacter } from './base64url.js';
import { canonicalizeToken, type CanonicalToken, type CanonicalizeOptions } from './canonical.js';
import { TokenIdentityError, messages } from './errors.js';

export interface AliasCensus {
  /** Strings other than this one that decode to the same three byte sequences. */
  readonly total: bigint;
  /** The subset that also verifies against the same key, all in the signature. */
  readonly verifying: bigint;
  readonly perSegment: {
    readonly header: bigint;
    readonly payload: bigint;
    readonly signature: bigint;
  };
}

interface SegmentModel {
  readonly text: string;
  /** Replacements for the final character, index 0 being the canonical one. */
  readonly finalCharacters: readonly string[];
  /** Trailing junk a decoder ignores, index 0 being the empty string. */
  readonly suffixes: readonly string[];
  /** Positions before the final character holding '-' or '_'. */
  readonly swappable: readonly number[];
}

function modelSegment(text: string): SegmentModel {
  // An empty segment is only reachable as a detached payload, and every axis
  // would turn it into a non-empty segment with a different meaning rather
  // than a different spelling of the same one, so it is modelled as fixed.
  if (text.length === 0) {
    return { text, finalCharacters: [''], suffixes: [''], swappable: [] };
  }

  const remainder = text.length % 4;
  const slack = slackBitsForLength(text.length);
  const lastIndex = text.length - 1;
  const base = valueOfCharacter(text.charCodeAt(lastIndex));

  const finalCharacters: string[] = [];
  for (let k = 0; k < 1 << Math.max(slack, 0); k++) {
    const character = ALPHABET.charAt(base | k);
    finalCharacters.push(character);
    const twin = standardTwin(character);
    if (twin !== undefined) finalCharacters.push(twin);
  }

  const suffixes = remainder === 0 ? ['', ...ALPHABET] : ['', '=', '=='];

  const swappable: number[] = [];
  for (let i = 0; i < lastIndex; i++) {
    if (standardTwin(text.charAt(i)) !== undefined) swappable.push(i);
  }

  return { text, finalCharacters, suffixes, swappable };
}

function standardTwin(character: string): string | undefined {
  if (character === '-') return '+';
  if (character === '_') return '/';
  return undefined;
}

function radixOf(model: SegmentModel): bigint {
  return (
    BigInt(model.finalCharacters.length) *
    BigInt(model.suffixes.length) *
    (1n << BigInt(model.swappable.length))
  );
}

function models(token: CanonicalToken): [SegmentModel, SegmentModel, SegmentModel] {
  return [
    modelSegment(token.header.text),
    modelSegment(token.payload.text),
    modelSegment(token.signature.text),
  ];
}

/**
 * Counts the strings a lenient decoder maps onto this credential's bytes.
 *
 * The count excludes the canonical token itself, so zero means the spelling
 * really is unique, which happens only for segments with no slack bits, no
 * '-' or '_', and a length that is not a multiple of four.
 */
export function aliasCensus(token: unknown, options: CanonicalizeOptions = {}): AliasCensus {
  const parsed = canonicalizeToken(token, options);
  const [header, payload, signature] = models(parsed);
  const headerRadix = radixOf(header);
  const payloadRadix = radixOf(payload);
  const signatureRadix = radixOf(signature);
  return {
    total: headerRadix * payloadRadix * signatureRadix - 1n,
    verifying: signatureRadix - 1n,
    perSegment: {
      header: headerRadix - 1n,
      payload: payloadRadix - 1n,
      signature: signatureRadix - 1n,
    },
  };
}

/** Shorthand for `aliasCensus(token).total`. */
export function aliasCount(token: unknown, options: CanonicalizeOptions = {}): bigint {
  return aliasCensus(token, options).total;
}

export interface AliasOptions extends CanonicalizeOptions {
  /**
   * How many spellings to materialise. Required, because the family is
   * routinely larger than memory and always larger than useful.
   */
  readonly limit: number;
}

/**
 * Materialises alias spellings, signature variations first.
 *
 * Written for test fixtures. Mint a token, feed these strings to whatever
 * stores or compares tokens, and see whether it treats them as one credential
 * or as many. A test that revokes and then checks the same string it minted
 * cannot fail, which is exactly why this bug survives so well.
 *
 * Signature axes vary fastest so that a small limit returns the spellings that
 * still verify, which are the ones that matter for a revocation bypass.
 */
export function aliasSpellings(token: unknown, options: AliasOptions): string[] {
  const limit = options.limit;
  if (!Number.isSafeInteger(limit) || limit < 0) {
    throw new TokenIdentityError('badArgument', messages.badLimit(String(limit)));
  }
  const parsed = canonicalizeToken(token, options);
  const segmentModels = models(parsed);
  const total = segmentModels.reduce((product, model) => product * radixOf(model), 1n);

  const out: string[] = [];
  for (let index = 1n; index < total && out.length < limit; index++) {
    out.push(render(segmentModels, index));
  }
  return out;
}

/**
 * Turns a mixed radix index into a spelling.
 *
 * Segment order is reversed so the signature is the fastest varying group,
 * and within a segment the final character varies before the suffix and the
 * alphabet swaps, so the classic trailing bit aliases come out first.
 */
function render(segmentModels: readonly SegmentModel[], index: bigint): string {
  let remaining = index;
  const rendered: string[] = ['', '', ''];
  for (let position = segmentModels.length - 1; position >= 0; position--) {
    const model = segmentModels[position];
    if (model === undefined) continue;

    const finalRadix = BigInt(model.finalCharacters.length);
    const finalDigit = Number(remaining % finalRadix);
    remaining /= finalRadix;

    const suffixRadix = BigInt(model.suffixes.length);
    const suffixDigit = Number(remaining % suffixRadix);
    remaining /= suffixRadix;

    const swapRadix = 1n << BigInt(model.swappable.length);
    const swapDigit = remaining % swapRadix;
    remaining /= swapRadix;

    rendered[position] = applyDigits(model, finalDigit, suffixDigit, swapDigit);
  }
  return rendered.join('.');
}

function applyDigits(
  model: SegmentModel,
  finalDigit: number,
  suffixDigit: number,
  swapDigit: bigint,
): string {
  if (model.text.length === 0) return '';

  const characters = [...model.text];
  for (let bit = 0; bit < model.swappable.length; bit++) {
    if (((swapDigit >> BigInt(bit)) & 1n) === 0n) continue;
    const position = model.swappable[bit];
    if (position === undefined) continue;
    const twin = standardTwin(characters[position] ?? '');
    if (twin !== undefined) characters[position] = twin;
  }
  characters[characters.length - 1] = model.finalCharacters[finalDigit] ?? '';
  return characters.join('') + (model.suffixes[suffixDigit] ?? '');
}
