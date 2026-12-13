/**
 * token-identity-canon: one name per credential, whatever it was spelled like.
 *
 * A compact JWS is three base64url segments. Base64url decoding ignores the
 * unused low bits of a final character, ignores whitespace, accepts padding
 * the compact serialization forbids, reads the standard alphabet as well as
 * the url safe one, and drops a leftover trailing character without saying so.
 * Every one of those is a way to write a different string that decodes to the
 * same bytes.
 *
 * For the signature segment that is not a curiosity. The signature covers
 * `header . payload`, so respelling the signature leaves the signing input
 * untouched and the respelled token still verifies against the same key. A
 * 64 byte ES256 or Ed25519 signature is 86 characters with four unused bits at
 * the end, which is sixteen strings that all verify. A 32 byte HS256 signature
 * is 43 characters with two unused bits, which is four. Add padding, alphabet
 * and a trailing newline and it is hundreds.
 *
 * So a denylist keyed on the token string, or on a hash of it, stores one
 * spelling and misses the rest, and no test notices because tests revoke
 * exactly the string they minted. Meanwhile the audit trail and the rate
 * limiter, each keyed on their own copy of the string, name the same
 * credential differently while every one of them looks internally consistent.
 *
 * This module reads each segment with a decoder that refuses non-canonical
 * trailing bits, padding, whitespace and alphabet, re-encodes the bytes and
 * requires a byte for byte round trip, and derives identity from a domain
 * separated hash of the canonical segment bytes. Ambiguity is refused, never
 * resolved: see the note at the top of canonical.ts for why normalising at a
 * gate is worse than refusing there.
 *
 * Zero runtime dependencies. Node builtins only.
 */

export {
  TokenIdentityError,
  isTokenIdentityError,
  type TokenIdentityErrorCode,
  type TokenIdentityErrorDetails,
  type SegmentName,
} from './errors.js';

export {
  ALPHABET,
  encodeCanonical,
  slackBitsForLength,
  valueOfCharacter,
} from './base64url.js';

export {
  canonicalizeToken,
  canonicalSpelling,
  type CanonicalizeOptions,
  type CanonicalSegment,
  type CanonicalToken,
  type HeaderParameters,
  type SpellingRepair,
} from './canonical.js';

export {
  aliasCensus,
  aliasCount,
  aliasSpellings,
  type AliasCensus,
  type AliasOptions,
} from './aliases.js';

export {
  IDENTITY_PREFIX,
  RevocationSet,
  keyFor,
  sameCredential,
  tokenIdentity,
  type TokenIdentity,
} from './identity.js';

export {
  findTokens,
  findTokensInJsonl,
  redactTokens,
  type JsonlTokenFinding,
  type Redaction,
  type TokenFinding,
} from './transcript.js';

import { canonicalizeToken, type CanonicalizeOptions } from './canonical.js';
import { TokenIdentityError, isTokenIdentityError } from './errors.js';
import { tokenIdentity, type TokenIdentity } from './identity.js';

export type Analysis =
  | { readonly ok: true; readonly identity: TokenIdentity }
  | { readonly ok: false; readonly error: TokenIdentityError };

/**
 * The non-throwing form, for the edge of a service.
 *
 * Everything else in this module throws, because a caller who has to write
 * `catch` reads the reason. At an HTTP boundary that is noise: the answer for
 * every refusal is the same rejection, and the message belongs in a log rather
 * than in control flow. Nothing here is more permissive; a token that would
 * throw returns `ok: false` with the identical error.
 */
export function analyze(token: unknown, options: CanonicalizeOptions = {}): Analysis {
  try {
    return { ok: true, identity: tokenIdentity(canonicalizeToken(token, options), options) };
  } catch (error) {
    if (isTokenIdentityError(error)) return { ok: false, error };
    throw error;
  }
}
