import { describe, expect, it } from 'vitest';
import {
  TokenIdentityError,
  analyze,
  canonicalizeToken,
  encodeCanonical,
  isTokenIdentityError,
  slackBitsForLength,
} from '../src/index.js';
import { assemble, bytesSegment, mint, segmentOf } from './mint.js';

const token = mint();
const [headerText = '', payloadText = '', signatureText = ''] = token.split('.');

function expectRefusal(value: unknown, code: string): TokenIdentityError {
  try {
    canonicalizeToken(value);
  } catch (error) {
    if (!isTokenIdentityError(error)) throw error;
    expect(error.code, error.message).toBe(code);
    return error;
  }
  throw new Error(`expected a refusal with code ${code}`);
}

describe('accepting the canonical spelling', () => {
  it('accepts a freshly minted token', () => {
    expect(canonicalizeToken(token).canonical).toBe(token);
  });

  it('returns the signing input a verifier signs over', () => {
    expect(canonicalizeToken(token).signingInput).toBe(`${headerText}.${payloadText}`);
  });

  it('returns the decoded bytes of each segment', () => {
    const parsed = canonicalizeToken(token);
    expect(Buffer.from(parsed.signature.bytes).toString('base64url')).toBe(signatureText);
    expect(new TextDecoder().decode(parsed.header.bytes)).toContain('"alg"');
  });

  it('reports the declared algorithm', () => {
    expect(canonicalizeToken(token).parameters.alg).toBe('HS256');
  });

  it('reports the header member names in source order', () => {
    expect(canonicalizeToken(token).parameters.names).toEqual(['alg', 'typ']);
  });

  it('reports kid when the header carries one', () => {
    const withKid = mint({ header: { alg: 'HS256', kid: 'rotation-3' } });
    expect(canonicalizeToken(withKid).parameters.kid).toBe('rotation-3');
  });

  it('leaves kid undefined when the header has none', () => {
    expect(canonicalizeToken(token).parameters.kid).toBeUndefined();
  });
});

describe('refusing spellings that decode to the same bytes', () => {
  it('refuses a trailing line feed', () => {
    const error = expectRefusal(token + '\n', 'whitespace');
    expect(error.segment).toBe('signature');
    expect(error.message).toContain('line feed');
  });

  it('refuses a leading space', () => {
    expectRefusal(' ' + token, 'whitespace');
  });

  it('refuses an interior carriage return', () => {
    expectRefusal(`${headerText}.${payloadText}\r.${signatureText}`, 'whitespace');
  });

  it('refuses a zero width space, which no reader would see', () => {
    expectRefusal(`${headerText}\u200B.${payloadText}.${signatureText}`, 'whitespace');
  });

  it('refuses padding on the signature', () => {
    const error = expectRefusal(token + '=', 'padding');
    expect(error.message).toContain('RFC 7515');
  });

  it('refuses the over-padded form', () => {
    expectRefusal(token + '==', 'padding');
  });

  it('refuses the standard base64 alphabet', () => {
    const swapped = assemble(
      '{"alg":"HS256"}',
      new Uint8Array([0xfb, 0xef, 0xbe]),
      new Uint8Array([1, 2, 3]),
    );
    const parts = swapped.split('.');
    expect(parts[1]).toContain('-');
    const laxed = `${parts[0]}.${(parts[1] ?? '').replace(/-/g, '+')}.${parts[2]}`;
    const error = expectRefusal(laxed, 'wrongAlphabet');
    expect(error.segment).toBe('payload');
  });

  it('refuses a final character carrying unused bits', () => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = signatureText.charAt(signatureText.length - 1);
    const dirty = alphabet.charAt(alphabet.indexOf(last) | 1);
    const error = expectRefusal(
      `${headerText}.${payloadText}.${signatureText.slice(0, -1)}${dirty}`,
      'trailingBits',
    );
    expect(error.segment).toBe('signature');
    expect(error.message).toContain('4 different final characters');
  });

  it('names the position of the offending character', () => {
    const error = expectRefusal(token + '\n', 'whitespace');
    expect(error.position).toBe(token.length);
  });

  it('refuses an orphan character that a decoder discards', () => {
    const error = expectRefusal(token + 'QQ', 'impossibleLength');
    expect(error.message).toContain('sixty four');
  });

  it('refuses a segment length that leaves a remainder of one', () => {
    expect(slackBitsForLength(45)).toBe(-1);
  });
});

describe('refusing tokens that are not compact JWS at all', () => {
  it('refuses a non-string', () => {
    expectRefusal(12345, 'notAString');
    expectRefusal(null, 'notAString');
    expectRefusal(undefined, 'notAString');
  });

  it('refuses an empty string', () => {
    expectRefusal('', 'emptyToken');
  });

  it('refuses two segments', () => {
    expectRefusal(`${headerText}.${payloadText}`, 'wrongSegmentCount');
  });

  it('refuses one segment', () => {
    expectRefusal(headerText, 'wrongSegmentCount');
  });

  it('names JWE when it sees five segments', () => {
    const error = expectRefusal(`${headerText}.a.b.c.d`, 'wrongSegmentCount');
    expect(error.message).toContain('JWE');
  });

  it('refuses four segments', () => {
    expectRefusal(`${token}.${signatureText}`, 'wrongSegmentCount');
  });

  it('refuses an empty signature, which is the unsecured JWS', () => {
    const error = expectRefusal(`${headerText}.${payloadText}.`, 'emptySegment');
    expect(error.message).toContain('unsecured');
  });

  it('refuses an empty header', () => {
    expectRefusal(`.${payloadText}.${signatureText}`, 'emptySegment');
  });

  it('refuses a character outside the alphabet', () => {
    const error = expectRefusal(`${headerText}.${payloadText}!.${signatureText}`, 'illegalCharacter');
    expect(error.segment).toBe('payload');
  });
});

describe('refusing headers two parsers could read differently', () => {
  it('refuses a header that is not valid UTF-8', () => {
    const bad = `${bytesSegment(new Uint8Array([0xff, 0xfe, 0xfd]))}.${payloadText}.${signatureText}`;
    expectRefusal(bad, 'headerEncoding');
  });

  it('refuses a header carrying a byte order mark', () => {
    const bytes = new TextEncoder().encode('\uFEFF{"alg":"HS256"}');
    expectRefusal(`${encodeCanonical(bytes)}.${payloadText}.${signatureText}`, 'headerByteOrderMark');
  });

  it('refuses a header that is not JSON', () => {
    expectRefusal(`${segmentOf('alg=HS256')}.${payloadText}.${signatureText}`, 'headerJson');
  });

  it('refuses a header that is a JSON array', () => {
    const error = expectRefusal(`${segmentOf('["HS256"]')}.${payloadText}.${signatureText}`, 'headerShape');
    expect(error.message).toContain('an array');
  });

  it('refuses a header that is a JSON string', () => {
    expectRefusal(`${segmentOf('"HS256"')}.${payloadText}.${signatureText}`, 'headerShape');
  });

  it('refuses a header that is null', () => {
    expectRefusal(`${segmentOf('null')}.${payloadText}.${signatureText}`, 'headerShape');
  });

  it('refuses a repeated header member', () => {
    const raw = '{"alg":"HS256","alg":"none"}';
    const error = expectRefusal(`${segmentOf(raw)}.${payloadText}.${signatureText}`, 'duplicateHeaderKey');
    expect(error.message).toContain('"alg"');
  });

  it('is not fooled by a repeated name nested inside another object', () => {
    const raw = '{"alg":"HS256","jwk":{"alg":"x","alg2":"y"}}';
    expect(canonicalizeToken(`${segmentOf(raw)}.${payloadText}.${signatureText}`).parameters.alg).toBe(
      'HS256',
    );
  });

  it('is not fooled by a colon inside a string value', () => {
    const raw = '{"alg":"HS256","x5u":"https://example.test/keys"}';
    expect(canonicalizeToken(`${segmentOf(raw)}.${payloadText}.${signatureText}`).parameters.names).toEqual([
      'alg',
      'x5u',
    ]);
  });

  it('is not fooled by an escaped quote inside a member name', () => {
    const raw = '{"alg":"HS256","a\\"b":1}';
    expect(canonicalizeToken(`${segmentOf(raw)}.${payloadText}.${signatureText}`).parameters.names).toEqual([
      'alg',
      'a"b',
    ]);
  });

  it('refuses a header with no alg', () => {
    expectRefusal(`${segmentOf('{"typ":"JWT"}')}.${payloadText}.${signatureText}`, 'missingAlg');
  });

  it('refuses an alg that is not a string', () => {
    const error = expectRefusal(`${segmentOf('{"alg":256}')}.${payloadText}.${signatureText}`, 'headerShape');
    expect(error.message).toContain('a number');
  });

  it('refuses a kid that is not a string', () => {
    expectRefusal(`${segmentOf('{"alg":"HS256","kid":7}')}.${payloadText}.${signatureText}`, 'headerShape');
  });

  it('accepts a payload that is not JSON, because RFC 7797 allows it', () => {
    const binary = `${headerText}.${bytesSegment(new Uint8Array([0, 1, 2, 3]))}.${signatureText}`;
    expect(canonicalizeToken(binary).payload.bytes).toEqual(new Uint8Array([0, 1, 2, 3]));
  });
});

describe('the detached payload has to be asked for', () => {
  it('refuses an empty payload by default', () => {
    const error = expectRefusal(`${headerText}..${signatureText}`, 'emptySegment');
    expect(error.message).toContain('detached');
  });

  it('accepts one when the caller opts in', () => {
    const parsed = canonicalizeToken(`${headerText}..${signatureText}`, { allowDetachedPayload: true });
    expect(parsed.detachedPayload).toBe(true);
    expect(parsed.payload.bytes).toEqual(new Uint8Array([]));
  });

  it('still refuses a non-canonical detached token', () => {
    expect(() =>
      canonicalizeToken(`${headerText}..${signatureText}=`, { allowDetachedPayload: true }),
    ).toThrow(TokenIdentityError);
  });
});

describe('the non-throwing edge form', () => {
  it('reports success with the identity attached', () => {
    const result = analyze(token);
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.identity.alg).toBe('HS256');
  });

  it('reports the identical error instead of throwing', () => {
    const result = analyze(token + '\n');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('whitespace');
      expect(result.error).toBeInstanceOf(TokenIdentityError);
    }
  });

  it('is never more permissive than the throwing form', () => {
    for (const bad of ['', 'a.b', token + '=', `${headerText}.${payloadText}.`]) {
      expect(analyze(bad).ok).toBe(false);
      expect(() => canonicalizeToken(bad)).toThrow(TokenIdentityError);
    }
  });
});
