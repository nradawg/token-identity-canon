/**
 * A strict base64url reader, and the canonical writer that proves it right.
 *
 * The reason this file exists at all is that the platform decoder is not a
 * function of the string. Measured on Node 24, every one of these returns
 * the single byte 0x41:
 *
 *   Buffer.from('QQ',   'base64url')    the canonical spelling
 *   Buffer.from('QR',   'base64url')    four unused low bits set
 *   Buffer.from('QQ=',  'base64url')    padded, which RFC 7515 forbids
 *   Buffer.from('QQ==', 'base64url')    padded differently
 *   Buffer.from('Q Q',  'base64url')    whitespace anywhere is skipped
 *
 * and Buffer.from('QQQQQ') returns the same three bytes as 'QQQQ', because a
 * lone leftover character at the end is dropped rather than diagnosed.
 *
 * So a decoder is a many to one map from strings to bytes, and any store
 * keyed on the string is keyed on an arbitrary representative of a set it
 * cannot see. This file makes the map one to one in the direction that
 * matters: exactly one string per byte sequence is accepted, and it is the
 * one the writer produces.
 */

import { TokenIdentityError, messages, type SegmentName } from './errors.js';

export const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const VALUE_OF: Int8Array = (() => {
  const table = new Int8Array(128).fill(-1);
  for (let i = 0; i < ALPHABET.length; i++) table[ALPHABET.charCodeAt(i)] = i;
  return table;
})();

/** Six bit value of a base64url character, or -1 if the character is not one. */
export function valueOfCharacter(code: number): number {
  if (code < 0 || code > 127) return -1;
  return VALUE_OF[code] ?? -1;
}

/**
 * How many low bits of the final character belong to no decoded byte.
 *
 * Four characters carry 24 bits and encode exactly 3 bytes, so only the
 * remainder matters. A remainder of 2 carries 12 bits for 1 byte and leaves
 * 4 slack bits, which is 16 spellings of the same final byte. A remainder of
 * 3 carries 18 bits for 2 bytes and leaves 2 slack bits, which is 4
 * spellings. A remainder of 1 is not a length any encoder produces.
 *
 * Returns -1 for the impossible remainder so callers can report it with the
 * segment name attached.
 */
export function slackBitsForLength(length: number): number {
  switch (length % 4) {
    case 0:
      return 0;
    case 2:
      return 4;
    case 3:
      return 2;
    default:
      return -1;
  }
}

/** Characters that are whitespace or invisible to at least one decoder somewhere. */
const SKIPPABLE = new Set([
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003,
  0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x200b, 0x200c, 0x200d, 0x2028,
  0x2029, 0x202f, 0x205f, 0x3000, 0xfeff,
]);

/** True for characters a lenient decoder skips rather than rejects. */
export function isSkippable(code: number): boolean {
  return SKIPPABLE.has(code);
}

/**
 * Rejects any character that is not base64url, with the reason attached.
 *
 * The classes are separated because they fail differently and a caller fixes
 * them differently. Padding and the standard alphabet are encoder mistakes
 * that still decode to the right bytes, whitespace is almost always transport
 * damage, and anything else is a token that never was one.
 *
 * `offset` is where this segment starts inside the whole token, so reported
 * positions index the string the caller actually holds.
 */
export function scanSegmentCharacters(
  token: string,
  segment: SegmentName,
  text: string,
  offset: number,
): void {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (valueOfCharacter(code) >= 0) continue;
    const at = offset + i;
    const character = text.charAt(i);
    if (character === '=') {
      throw new TokenIdentityError('padding', messages.padding(token, at, segment), {
        segment,
        position: at,
      });
    }
    if (character === '+' || character === '/') {
      throw new TokenIdentityError(
        'wrongAlphabet',
        messages.wrongAlphabet(token, at, segment, character),
        { segment, position: at },
      );
    }
    if (SKIPPABLE.has(code)) {
      throw new TokenIdentityError('whitespace', messages.whitespace(token, at, segment), {
        segment,
        position: at,
      });
    }
    throw new TokenIdentityError(
      'illegalCharacter',
      messages.illegalCharacter(token, at, segment),
      { segment, position: at },
    );
  }
}

/**
 * Decodes a segment that has already passed the character scan.
 *
 * Written out rather than delegated to Buffer.from on purpose. Buffer.from is
 * the thing being defended against: it would accept the very strings this
 * module is here to reject, so using it to produce the bytes and then
 * comparing spellings would leave the whole guarantee resting on the
 * comparison alone.
 */
export function decodeChecked(text: string): Uint8Array {
  const remainder = text.length % 4;
  const groups = (text.length - remainder) / 4;
  const tail = remainder === 0 ? 0 : remainder - 1;
  const out = new Uint8Array(groups * 3 + tail);

  let o = 0;
  let i = 0;
  for (let g = 0; g < groups; g++, i += 4) {
    const a = valueOfCharacter(text.charCodeAt(i));
    const b = valueOfCharacter(text.charCodeAt(i + 1));
    const c = valueOfCharacter(text.charCodeAt(i + 2));
    const d = valueOfCharacter(text.charCodeAt(i + 3));
    out[o++] = ((a << 2) | (b >> 4)) & 0xff;
    out[o++] = ((b << 4) | (c >> 2)) & 0xff;
    out[o++] = ((c << 6) | d) & 0xff;
  }
  if (remainder === 2) {
    const a = valueOfCharacter(text.charCodeAt(i));
    const b = valueOfCharacter(text.charCodeAt(i + 1));
    out[o++] = ((a << 2) | (b >> 4)) & 0xff;
  } else if (remainder === 3) {
    const a = valueOfCharacter(text.charCodeAt(i));
    const b = valueOfCharacter(text.charCodeAt(i + 1));
    const c = valueOfCharacter(text.charCodeAt(i + 2));
    out[o++] = ((a << 2) | (b >> 4)) & 0xff;
    out[o++] = ((b << 4) | (c >> 2)) & 0xff;
  }
  return out;
}

/** The one spelling this module accepts: base64url, unpadded, slack bits zero. */
export function encodeCanonical(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1] ?? 0;
    const c = bytes[i + 2] ?? 0;
    out +=
      ALPHABET.charAt(a >> 2) +
      ALPHABET.charAt(((a << 4) | (b >> 4)) & 0x3f) +
      ALPHABET.charAt(((b << 2) | (c >> 6)) & 0x3f) +
      ALPHABET.charAt(c & 0x3f);
  }
  const left = bytes.length - i;
  if (left === 1) {
    const a = bytes[i] ?? 0;
    out += ALPHABET.charAt(a >> 2) + ALPHABET.charAt((a << 4) & 0x3f);
  } else if (left === 2) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1] ?? 0;
    out +=
      ALPHABET.charAt(a >> 2) +
      ALPHABET.charAt(((a << 4) | (b >> 4)) & 0x3f) +
      ALPHABET.charAt((b << 2) & 0x3f);
  }
  return out;
}

/**
 * Full strict read of one segment: characters, length, slack bits, round trip.
 *
 * The round trip at the end looks redundant next to the explicit slack bit
 * check, and keeping both is deliberate. The explicit check produces the
 * message a caller can act on, naming the character and the number of
 * spellings it hides. The round trip is the check whose correctness does not
 * depend on the list of explicit rules being complete: if a decoding quirk
 * exists that this file has never heard of, the re-encoded string will differ
 * from the input and the segment is refused anyway. A rule I forgot is the
 * failure mode that matters here, because every forgotten rule is another
 * spelling that a revocation set will miss in production and no test will
 * catch, since tests revoke exactly the string they minted.
 */
export function readSegmentStrict(
  token: string,
  segment: SegmentName,
  text: string,
  offset: number,
): Uint8Array {
  scanSegmentCharacters(token, segment, text, offset);

  const slack = slackBitsForLength(text.length);
  if (slack < 0) {
    throw new TokenIdentityError(
      'impossibleLength',
      messages.impossibleLength(segment, text.length),
      { segment, position: offset },
    );
  }

  if (slack > 0 && text.length > 0) {
    const lastIndex = text.length - 1;
    const value = valueOfCharacter(text.charCodeAt(lastIndex));
    const mask = (1 << slack) - 1;
    if ((value & mask) !== 0) {
      throw new TokenIdentityError(
        'trailingBits',
        messages.trailingBits(
          segment,
          text.charAt(lastIndex),
          offset + lastIndex,
          slack,
          ALPHABET.charAt(value & ~mask & 0x3f),
        ),
        { segment, position: offset + lastIndex },
      );
    }
  }

  const bytes = decodeChecked(text);
  const reEncoded = encodeCanonical(bytes);
  if (reEncoded !== text) {
    throw new TokenIdentityError('roundTrip', messages.roundTrip(segment, reEncoded), {
      segment,
      position: offset,
    });
  }
  return bytes;
}
