/**
 * Turning a canonical token into names that different subsystems can share.
 *
 * Three decisions here, each of which has an obvious alternative that is wrong.
 *
 * IDENTITY IS OVER BYTES, NOT OVER THE STRING. The canonical string is a
 * function of the bytes, so hashing either would work for a token this module
 * has already accepted. Bytes are used because the guarantee then reads as a
 * property of the credential rather than of one encoding of it: if a caller
 * later stores tokens padded for a legacy consumer, or splits header and
 * payload into separate columns, the identity is unchanged and old rows still
 * match.
 *
 * FIELDS ARE LENGTH PREFIXED, NOT CONCATENATED. A period cannot appear in the
 * base64url alphabet, so joining the three segments with one happens to be
 * unambiguous. Purposes are different: they are arbitrary caller strings, and
 * concatenating them means keyFor(id, 'revoke') and keyFor(idShiftedByOne,
 * 'evoke') can collide. An eight byte big endian length before every field
 * removes the whole class, and applying it uniformly means no future field can
 * reintroduce it.
 *
 * PURPOSES ARE MANDATORY AND SEPARATE. The revocation set, the replay cache,
 * the rate limiter and the audit index all want a name for the same
 * credential, and if they share one string then an entry written by one
 * answers a lookup made by another. Each purpose gets its own domain separated
 * derivation, so they name the same credential without being interchangeable.
 */

import { createHash } from 'node:crypto';
import { encodeCanonical } from './base64url.js';
import { canonicalizeToken, type CanonicalToken, type CanonicalizeOptions } from './canonical.js';
import { TokenIdentityError, describeValue, messages } from './errors.js';

const DOMAIN = 'token-identity-canon/v1';

/**
 * Stamped on every derived name.
 *
 * A stored key outlives the code that made it. If the derivation ever changes,
 * the prefix changes with it, and a store holding both sees two different keys
 * rather than silently treating an old name and a new one as the same
 * credential or, worse, as different ones without saying so.
 */
export const IDENTITY_PREFIX = 'tic1_';

export interface TokenIdentity {
  /** Names the whole credential: header bytes, payload bytes, signature bytes. */
  readonly id: string;
  /** Names what the signature covers, so re-signings of one claim set group together. */
  readonly signingInputId: string;
  /** Names the signature bytes alone, which is what a replay of a live token repeats. */
  readonly signatureId: string;
  /** The single spelling this identity belongs to. */
  readonly canonical: string;
  readonly alg: string;
  readonly kid?: string;
  readonly detachedPayload: boolean;
}

function field(bytes: Uint8Array): Uint8Array {
  const framed = new Uint8Array(8 + bytes.length);
  new DataView(framed.buffer).setBigUint64(0, BigInt(bytes.length), false);
  framed.set(bytes, 8);
  return framed;
}

const encoder = new TextEncoder();

function digest(kind: string, parts: readonly (Uint8Array | string)[]): string {
  const hash = createHash('sha256');
  hash.update(field(encoder.encode(DOMAIN)));
  hash.update(field(encoder.encode(kind)));
  for (const part of parts) {
    hash.update(field(typeof part === 'string' ? encoder.encode(part) : part));
  }
  // The digest is 32 bytes, which encodes to 43 characters with two slack
  // bits. Those bits are zero here because this encoder writes them zero, so
  // an identity is itself canonical and can be fed back through this module.
  return IDENTITY_PREFIX + encodeCanonical(new Uint8Array(hash.digest()));
}

/**
 * Derives the identity of a canonical compact JWS.
 *
 * Accepts a token string, which is canonicalized first and therefore refused
 * if it is not already canonical, or a `CanonicalToken` from an earlier call.
 */
export function tokenIdentity(
  token: unknown,
  options: CanonicalizeOptions = {},
): TokenIdentity {
  const parsed = asCanonical(token, options);
  const identity: {
    id: string;
    signingInputId: string;
    signatureId: string;
    canonical: string;
    alg: string;
    kid?: string;
    detachedPayload: boolean;
  } = {
    id: digest('token', [parsed.header.bytes, parsed.payload.bytes, parsed.signature.bytes]),
    signingInputId: digest('signing-input', [parsed.header.bytes, parsed.payload.bytes]),
    signatureId: digest('signature', [parsed.signature.bytes]),
    canonical: parsed.canonical,
    alg: parsed.parameters.alg,
    detachedPayload: parsed.detachedPayload,
  };
  if (parsed.parameters.kid !== undefined) identity.kid = parsed.parameters.kid;
  return identity;
}

function asCanonical(token: unknown, options: CanonicalizeOptions): CanonicalToken {
  if (isCanonicalToken(token)) return token;
  return canonicalizeToken(token, options);
}

function isCanonicalToken(value: unknown): value is CanonicalToken {
  return (
    typeof value === 'object' &&
    value !== null &&
    'canonical' in value &&
    'signingInput' in value &&
    'signature' in value
  );
}

/**
 * Derives a per purpose key for a credential.
 *
 * Built from the identity rather than recomputed from the token, so a purpose
 * key can only exist for a credential that already passed canonicalization.
 * That ordering matters: it means there is no path that produces a storable
 * key for a string this module would refuse.
 */
export function keyFor(
  subject: string | TokenIdentity | CanonicalToken,
  purpose: string,
  options: CanonicalizeOptions = {},
): string {
  if (typeof purpose !== 'string' || purpose.length === 0) {
    throw new TokenIdentityError('badArgument', messages.badPurpose(describeValue(purpose)));
  }
  const id = typeof subject === 'object' && 'id' in subject
    ? subject.id
    : tokenIdentity(subject, options).id;
  return digest('purpose', [purpose, id]);
}

/**
 * True when two strings are spellings of one credential.
 *
 * Both sides are canonicalized, so this throws rather than returning false for
 * a token it cannot name. Returning false would report "these are different
 * credentials" about a string that is not a credential at all.
 *
 * The comparison is not constant time and does not need to be. An identity is
 * a hash of a token, not the token, which is also why an identity is the value
 * to put in a log line.
 */
export function sameCredential(
  a: unknown,
  b: unknown,
  options: CanonicalizeOptions = {},
): boolean {
  return tokenIdentity(a, options).id === tokenIdentity(b, options).id;
}

/**
 * A revocation set that cannot be bypassed by respelling the token.
 *
 * The whole class is thin on purpose. The interesting decision is that both
 * methods refuse a token they cannot canonicalize instead of answering it. A
 * denylist that returns false for a malformed string is answering "this
 * credential is not revoked" about a string whose credential it could not
 * determine, which is the wrong answer to give at a gate. Callers who need a
 * non-throwing form should run `analyze` first and reject on failure.
 */
export class RevocationSet {
  private readonly entries = new Set<string>();
  private readonly options: CanonicalizeOptions;

  constructor(options: CanonicalizeOptions = {}) {
    this.options = options;
  }

  /** Revokes a credential and returns the stored key. */
  revoke(token: string | TokenIdentity | CanonicalToken): string {
    const key = keyFor(token, 'revocation', this.options);
    this.entries.add(key);
    return key;
  }

  isRevoked(token: string | TokenIdentity | CanonicalToken): boolean {
    return this.entries.has(keyFor(token, 'revocation', this.options));
  }

  /** Membership by key, for a store that was loaded from somewhere else. */
  hasKey(key: string): boolean {
    return this.entries.has(key);
  }

  add(key: string): void {
    this.entries.add(key);
  }

  get size(): number {
    return this.entries.size;
  }

  keys(): string[] {
    return [...this.entries];
  }
}
