import { describe, expect, it } from 'vitest';
import {
  TokenIdentityError,
  aliasCensus,
  aliasCount,
  aliasSpellings,
  canonicalSpelling,
  canonicalizeToken,
  tokenIdentity,
} from '../src/index.js';
import {
  assemble,
  laxBytes,
  mint,
  plainSignature,
  segmentOf,
  sha256Hex,
  verifyHs256,
} from './mint.js';

const token = mint();

describe('the aliases are real, measured against the platform decoder', () => {
  it('gives a 32 byte signature four final characters that decode alike', () => {
    const signature = token.split('.')[2] ?? '';
    expect(signature.length).toBe(43);
    const bytes = Buffer.from(signature, 'base64url');
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const matches = [...alphabet].filter((c) =>
      Buffer.from(signature.slice(0, -1) + c, 'base64url').equals(bytes),
    );
    expect(matches).toHaveLength(4);
  });

  it('gives a 64 byte signature sixteen final characters that decode alike', () => {
    const wide = assemble('{"alg":"EdDSA"}', new Uint8Array([1, 2, 3]), plainSignature(64));
    const signature = wide.split('.')[2] ?? '';
    expect(signature.length).toBe(86);
    const bytes = Buffer.from(signature, 'base64url');
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const matches = [...alphabet].filter((c) =>
      Buffer.from(signature.slice(0, -1) + c, 'base64url').equals(bytes),
    );
    expect(matches).toHaveLength(16);
  });

  it('decodes the padded spelling to the same bytes', () => {
    const signature = token.split('.')[2] ?? '';
    expect(Buffer.from(signature + '=', 'base64url').equals(Buffer.from(signature, 'base64url'))).toBe(true);
    expect(Buffer.from(signature + '==', 'base64url').equals(Buffer.from(signature, 'base64url'))).toBe(true);
  });

  it('decodes the standard alphabet spelling to the same bytes', () => {
    const withDash = Buffer.from(new Uint8Array([0xfb, 0xef, 0xbe])).toString('base64url');
    expect(withDash).toContain('-');
    expect(
      Buffer.from(withDash.replace(/-/g, '+'), 'base64url').equals(Buffer.from(withDash, 'base64url')),
    ).toBe(true);
  });

  it('skips a trailing line feed picked up from a copied header', () => {
    expect(laxBytes(token + '\n')).toEqual(laxBytes(token));
  });

  it('drops an orphan character appended to a segment of length divisible by four', () => {
    const segment = segmentOf('abc');
    expect(segment.length % 4).toBe(0);
    expect(Buffer.from(segment + 'Q', 'base64url').equals(Buffer.from(segment, 'base64url'))).toBe(true);
  });
});

describe('the census counts the family', () => {
  const clean = assemble('{"alg":"HS256"}', new Uint8Array([9, 9, 9]), plainSignature(32));

  it('reports every enumerated spelling', () => {
    const census = aliasCensus(clean);
    expect(aliasSpellings(clean, { limit: 100000 })).toHaveLength(Number(census.total));
  });

  it('counts the signature family as four final characters times three paddings', () => {
    const census = aliasCensus(clean);
    expect(census.perSegment.signature).toBe(11n);
    expect(census.verifying).toBe(11n);
  });

  it('counts a payload whose length is divisible by four as sixty five suffixes', () => {
    // Three payload bytes encode to four characters with no slack, so the only
    // axis left is the orphan character a decoder discards.
    const census = aliasCensus(clean);
    expect(census.perSegment.payload).toBe(64n);
  });

  it('agrees with aliasCount', () => {
    expect(aliasCount(clean)).toBe(aliasCensus(clean).total);
  });

  it('multiplies the segments together', () => {
    const census = aliasCensus(clean);
    const { header, payload, signature } = census.perSegment;
    expect(census.total).toBe((header + 1n) * (payload + 1n) * (signature + 1n) - 1n);
  });

  it('reaches into the thousands for an ordinary token', () => {
    expect(aliasCount(token)).toBeGreaterThan(1000n);
  });

  it('refuses a negative limit', () => {
    expect(() => aliasSpellings(token, { limit: -1 })).toThrow(TokenIdentityError);
  });

  it('refuses a fractional limit', () => {
    expect(() => aliasSpellings(token, { limit: 2.5 })).toThrow(/non-negative safe integer/);
  });

  it('returns nothing at a limit of zero', () => {
    expect(aliasSpellings(token, { limit: 0 })).toEqual([]);
  });

  it('never repeats a spelling', () => {
    const spellings = aliasSpellings(token, { limit: 500 });
    expect(new Set(spellings).size).toBe(spellings.length);
  });

  it('never returns the canonical spelling', () => {
    expect(aliasSpellings(token, { limit: 500 })).not.toContain(token);
  });

  it('refuses to enumerate a token it would not accept', () => {
    expect(() => aliasSpellings(token + '\n', { limit: 1 })).toThrow(TokenIdentityError);
  });
});

describe('every enumerated spelling decodes to the same bytes', () => {
  const spellings = aliasSpellings(token, { limit: 400 });

  it('produces spellings to check', () => {
    expect(spellings.length).toBe(400);
  });

  it('decodes each one to the same three byte sequences', () => {
    const expected = laxBytes(token);
    for (const spelling of spellings) {
      expect(laxBytes(spelling), spelling).toEqual(expected);
    }
  });

  it('differs from the canonical token as a string every time', () => {
    for (const spelling of spellings) expect(spelling).not.toBe(token);
  });
});

describe('the signature family still authenticates, which is the bypass', () => {
  const census = aliasCensus(token);
  const verifying = aliasSpellings(token, { limit: Number(census.verifying) });

  it('mints a token that verifies', () => {
    expect(verifyHs256(token)).toBe(true);
  });

  it('verifies every signature respelling against the same key', () => {
    expect(verifying.length).toBeGreaterThan(3);
    for (const spelling of verifying) {
      expect(verifyHs256(spelling), spelling).toBe(true);
    }
  });

  it('stops verifying once the respelling reaches the payload', () => {
    const beyond = aliasSpellings(token, { limit: Number(census.verifying) + 1 })[
      Number(census.verifying)
    ];
    expect(beyond).toBeDefined();
    expect(verifyHs256(beyond ?? '')).toBe(false);
  });

  it('is missed by a denylist keyed on the token string', () => {
    const denylist = new Set<string>([token]);
    expect(denylist.has(token)).toBe(true);
    for (const spelling of verifying) expect(denylist.has(spelling)).toBe(false);
  });

  it('is missed by a denylist keyed on a hash of the token string', () => {
    const denylist = new Set<string>([sha256Hex(token)]);
    for (const spelling of verifying) expect(denylist.has(sha256Hex(spelling))).toBe(false);
  });

  it('is missed by a denylist that masks the trailing bits but nothing else', () => {
    // The obvious partial fix: clear the slack bits of each final character.
    // It closes the trailing bit axis and leaves padding, alphabet and the
    // orphan character wide open, which is why this module requires a round
    // trip instead of a mask.
    const maskLast = (value: string): string =>
      value
        .split('.')
        .map((part) => {
          const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
          const slack = part.length % 4 === 2 ? 4 : part.length % 4 === 3 ? 2 : 0;
          if (slack === 0 || part.length === 0) return part;
          const index = alphabet.indexOf(part.charAt(part.length - 1));
          if (index < 0) return part;
          return part.slice(0, -1) + alphabet.charAt(index & ~((1 << slack) - 1));
        })
        .join('.');
    const denylist = new Set<string>([maskLast(token)]);
    const missed = verifying.filter((spelling) => !denylist.has(maskLast(spelling)));
    expect(missed.length).toBeGreaterThan(0);
  });

  it('is refused outright by the strict reader', () => {
    for (const spelling of verifying) {
      expect(() => canonicalizeToken(spelling), spelling).toThrow(TokenIdentityError);
    }
  });

  it('repairs to the one canonical spelling', () => {
    for (const spelling of verifying) {
      expect(canonicalSpelling(spelling).canonical).toBe(token);
    }
  });

  it('lands on one identity for the whole family', () => {
    const expected = tokenIdentity(token).id;
    for (const spelling of verifying) {
      expect(tokenIdentity(canonicalSpelling(spelling).token).id).toBe(expected);
    }
  });
});
