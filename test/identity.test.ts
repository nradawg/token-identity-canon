import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  IDENTITY_PREFIX,
  RevocationSet,
  TokenIdentityError,
  canonicalSpelling,
  canonicalizeToken,
  keyFor,
  sameCredential,
  tokenIdentity,
} from '../src/index.js';
import { assemble, laxBytes, mint, segmentOf } from './mint.js';

const token = mint();
const [headerText = '', payloadText = '', signatureText = ''] = token.split('.');

describe('identity names the credential', () => {
  it('is stable across calls', () => {
    expect(tokenIdentity(token).id).toBe(tokenIdentity(token).id);
  });

  it('carries the version prefix', () => {
    expect(tokenIdentity(token).id.startsWith(IDENTITY_PREFIX)).toBe(true);
  });

  it('is itself canonical, so it can be fed back through this module', () => {
    const body = tokenIdentity(token).id.slice(IDENTITY_PREFIX.length);
    expect(body).toHaveLength(43);
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    expect(alphabet.indexOf(body.charAt(42)) & 3).toBe(0);
  });

  it('changes when a payload byte changes', () => {
    const other = mint({ payload: { sub: 'account-8', iat: 1700000000 } });
    expect(tokenIdentity(other).id).not.toBe(tokenIdentity(token).id);
  });

  it('changes when the signature changes', () => {
    const other = assemble('{"alg":"HS256"}', new Uint8Array([1, 2, 3]), new Uint8Array([4, 5]));
    const shifted = assemble('{"alg":"HS256"}', new Uint8Array([1, 2, 3]), new Uint8Array([4, 6]));
    expect(tokenIdentity(other).id).not.toBe(tokenIdentity(shifted).id);
  });

  it('reports the declared algorithm alongside the identity', () => {
    expect(tokenIdentity(token).alg).toBe('HS256');
  });

  it('reports kid when there is one', () => {
    expect(tokenIdentity(mint({ header: { alg: 'HS256', kid: 'k9' } })).kid).toBe('k9');
  });

  it('accepts a CanonicalToken without re-parsing the string', () => {
    expect(tokenIdentity(canonicalizeToken(token)).id).toBe(tokenIdentity(token).id);
  });

  it('refuses a spelling the strict reader would refuse', () => {
    expect(() => tokenIdentity(token + '\n')).toThrow(TokenIdentityError);
  });
});

describe('the three names are separated', () => {
  it('gives different names to the token, its signing input and its signature', () => {
    const identity = tokenIdentity(token);
    expect(new Set([identity.id, identity.signingInputId, identity.signatureId]).size).toBe(3);
  });

  it('groups two signatures over one claim set under the same signing input name', () => {
    const first = `${headerText}.${payloadText}.${segmentOf('one')}`;
    const second = `${headerText}.${payloadText}.${segmentOf('two')}`;
    expect(tokenIdentity(first).signingInputId).toBe(tokenIdentity(second).signingInputId);
    expect(tokenIdentity(first).id).not.toBe(tokenIdentity(second).id);
  });

  it('gives one signature the same name under two different payloads', () => {
    const first = assemble('{"alg":"HS256"}', new Uint8Array([1]), new Uint8Array([7, 7]));
    const second = assemble('{"alg":"HS256"}', new Uint8Array([2]), new Uint8Array([7, 7]));
    expect(tokenIdentity(first).signatureId).toBe(tokenIdentity(second).signatureId);
    expect(tokenIdentity(first).id).not.toBe(tokenIdentity(second).id);
  });
});

describe('length framing, which plain concatenation gets wrong', () => {
  const left = assemble('{"alg":"HS256"}', new Uint8Array([1, 2, 3]), new Uint8Array([4, 5]));
  const right = assemble('{"alg":"HS256"}', new Uint8Array([1, 2]), new Uint8Array([3, 4, 5]));

  it('builds two genuinely different credentials', () => {
    expect(left).not.toBe(right);
    expect(canonicalizeToken(left).payload.bytes).not.toEqual(canonicalizeToken(right).payload.bytes);
  });

  it('collides under a hash of the concatenated segment bytes', () => {
    const naive = (value: string): string => {
      const parsed = canonicalizeToken(value);
      const joined = Buffer.concat([
        Buffer.from(parsed.header.bytes),
        Buffer.from(parsed.payload.bytes),
        Buffer.from(parsed.signature.bytes),
      ]);
      return createHash('sha256').update(joined).digest('hex');
    };
    expect(naive(left)).toBe(naive(right));
  });

  it('does not collide here', () => {
    expect(tokenIdentity(left).id).not.toBe(tokenIdentity(right).id);
  });
});

describe('purpose keys', () => {
  it('are stable for one purpose', () => {
    expect(keyFor(token, 'revocation')).toBe(keyFor(token, 'revocation'));
  });

  it('differ between purposes for the same credential', () => {
    const purposes = ['revocation', 'replay', 'rate-limit', 'audit'];
    const keys = purposes.map((purpose) => keyFor(token, purpose));
    expect(new Set(keys).size).toBe(purposes.length);
  });

  it('differ from the identity itself', () => {
    expect(keyFor(token, 'revocation')).not.toBe(tokenIdentity(token).id);
  });

  it('accept a string, an identity and a canonical token alike', () => {
    const fromString = keyFor(token, 'revocation');
    expect(keyFor(tokenIdentity(token), 'revocation')).toBe(fromString);
    expect(keyFor(canonicalizeToken(token), 'revocation')).toBe(fromString);
  });

  it('refuse an empty purpose', () => {
    expect(() => keyFor(token, '')).toThrow(/non-empty string/);
  });

  it('refuse a purpose that is not a string', () => {
    expect(() => keyFor(token, 7 as unknown as string)).toThrow(TokenIdentityError);
  });

  it('refuse a token the strict reader would refuse', () => {
    expect(() => keyFor(token + '=', 'revocation')).toThrow(TokenIdentityError);
  });
});

describe('sameCredential', () => {
  it('is true for the same token', () => {
    expect(sameCredential(token, token)).toBe(true);
  });

  it('is false for a different token', () => {
    expect(sameCredential(token, mint({ payload: { sub: 'other' } }))).toBe(false);
  });

  it('refuses rather than answering false for a token it cannot name', () => {
    expect(() => sameCredential(token, token + '\n')).toThrow(TokenIdentityError);
  });
});

describe('RevocationSet', () => {
  it('recognises the credential it revoked', () => {
    const set = new RevocationSet();
    set.revoke(token);
    expect(set.isRevoked(token)).toBe(true);
  });

  it('leaves other credentials alone', () => {
    const set = new RevocationSet();
    set.revoke(token);
    expect(set.isRevoked(mint({ payload: { sub: 'someone-else' } }))).toBe(false);
  });

  it('refuses a respelled token instead of answering false about it', () => {
    const set = new RevocationSet();
    set.revoke(token);
    expect(() => set.isRevoked(token + '\n')).toThrow(TokenIdentityError);
  });

  it('recognises a respelled token once it has been repaired', () => {
    const set = new RevocationSet();
    set.revoke(token);
    expect(set.isRevoked(canonicalSpelling(token + '=').token)).toBe(true);
  });

  it('stores one entry however many times the same credential is revoked', () => {
    const set = new RevocationSet();
    set.revoke(token);
    set.revoke(canonicalizeToken(token));
    set.revoke(tokenIdentity(token));
    expect(set.size).toBe(1);
  });

  it('stores a key that is not the identity, so entries cannot answer other lookups', () => {
    const set = new RevocationSet();
    const key = set.revoke(token);
    expect(key).not.toBe(tokenIdentity(token).id);
    expect(key).not.toBe(keyFor(token, 'rate-limit'));
    expect(set.hasKey(key)).toBe(true);
  });

  it('loads keys from somewhere else', () => {
    const set = new RevocationSet();
    set.add(keyFor(token, 'revocation'));
    expect(set.isRevoked(token)).toBe(true);
    expect(set.keys()).toHaveLength(1);
  });

  it('carries its options into every lookup', () => {
    const detached = `${headerText}..${signatureText}`;
    const set = new RevocationSet({ allowDetachedPayload: true });
    set.revoke(detached);
    expect(set.isRevoked(detached)).toBe(true);
    expect(() => new RevocationSet().isRevoked(detached)).toThrow(TokenIdentityError);
  });
});

describe('canonicalSpelling, for migrating a store that was keyed on strings', () => {
  it('leaves a canonical token alone and says so', () => {
    const repair = canonicalSpelling(token);
    expect(repair.canonical).toBe(token);
    expect(repair.changes).toEqual([]);
  });

  it('removes whitespace', () => {
    const repair = canonicalSpelling(`  ${token}\n`);
    expect(repair.canonical).toBe(token);
    expect(repair.changes.join(' ')).toContain('whitespace');
  });

  it('removes padding', () => {
    const repair = canonicalSpelling(token + '==');
    expect(repair.canonical).toBe(token);
    expect(repair.changes.join(' ')).toContain('padding');
  });

  it('rewrites the standard alphabet', () => {
    const source = assemble(
      '{"alg":"HS256"}',
      new Uint8Array([0xfb, 0xef, 0xbe]),
      new Uint8Array([1, 2, 3]),
    );
    const parts = source.split('.');
    const laxed = `${parts[0]}.${(parts[1] ?? '').replace(/-/g, '+')}.${parts[2]}`;
    const repair = canonicalSpelling(laxed);
    expect(repair.canonical).toBe(source);
    expect(repair.changes.join(' ')).toContain('base64url');
  });

  it('drops an orphan character', () => {
    // The header is 36 characters, a multiple of four, so one appended
    // character is a spelling rather than a different credential.
    const orphaned = `${headerText}Q.${payloadText}.${signatureText}`;
    expect(laxBytes(orphaned)).toEqual(laxBytes(token));
    const repair = canonicalSpelling(orphaned);
    expect(repair.canonical).toBe(token);
    expect(repair.changes.join(' ')).toContain('six bits');
  });

  it('clears unused trailing bits', () => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const dirty = alphabet.charAt(alphabet.indexOf(signatureText.charAt(42)) | 3);
    const repair = canonicalSpelling(`${headerText}.${payloadText}.${signatureText.slice(0, -1)}${dirty}`);
    expect(repair.canonical).toBe(token);
    expect(repair.changes.join(' ')).toContain('unused low bits');
  });

  it('handles every axis at once', () => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const dirty = alphabet.charAt(alphabet.indexOf(signatureText.charAt(42)) | 1);
    const mangled = ` ${headerText}.${payloadText}.${signatureText.slice(0, -1)}${dirty}=\n`;
    const repair = canonicalSpelling(mangled);
    expect(repair.canonical).toBe(token);
    expect(repair.changes.length).toBeGreaterThanOrEqual(3);
  });

  it('never changes the bytes a lenient decoder would have produced', () => {
    const mangled = ` ${token}==\n`;
    expect(laxBytes(canonicalSpelling(mangled).canonical)).toEqual(laxBytes(mangled));
  });

  it('returns a canonical token ready for identity', () => {
    const repair = canonicalSpelling(token + '=');
    expect(tokenIdentity(repair.token).id).toBe(tokenIdentity(token).id);
  });

  it('refuses padding that is not at the end of a segment', () => {
    expect(() => canonicalSpelling(`${headerText}.${payloadText}=x.${signatureText}`)).toThrow(
      /cannot be repaired/,
    );
  });

  it('refuses a character that is not base64url at all', () => {
    expect(() => canonicalSpelling(`${headerText}.${payloadText}!.${signatureText}`)).toThrow(
      /cannot be repaired/,
    );
  });

  it('refuses the wrong number of segments', () => {
    expect(() => canonicalSpelling(`${headerText}.${payloadText}`)).toThrow(TokenIdentityError);
  });

  it('refuses a non-string', () => {
    expect(() => canonicalSpelling(null)).toThrow(TokenIdentityError);
  });

  it('refuses a repaired token whose header is still unreadable', () => {
    expect(() => canonicalSpelling(`${segmentOf('not json')}.${payloadText}.${signatureText}=`)).toThrow(
      TokenIdentityError,
    );
  });

  it('is idempotent', () => {
    const once = canonicalSpelling(token + '=').canonical;
    expect(canonicalSpelling(once).canonical).toBe(once);
  });
});
