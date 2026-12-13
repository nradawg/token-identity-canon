# token-identity-canon

Give a compact JWS one name, so revocation, replay, rate limiting and audit all mean the same credential no matter how it was spelled.

```ts
import {
  RevocationSet,
  aliasCensus,
  canonicalizeToken,
  keyFor,
  tokenIdentity,
} from 'token-identity-canon';

const identity = tokenIdentity(token);   // token is the compact JWS exactly as received
identity.id;              // 'tic1__21sKNjZ940LcMln7XG1yVWSy5sZWYngXcHstVbkGVc'
identity.signingInputId;  // names the header and payload, so re-signings group
identity.alg;             // 'HS256', read from the canonical header

keyFor(identity, 'revocation');  // 'tic1_dq1JknZbCtI519ZzRNHCLTQIRar9-DJ12uPpsSvK9Ag'
keyFor(identity, 'rate-limit');  // 'tic1_SmhYGn0q88gCZn7p_Df7SgXxmCVfen4kYjuMnivB6zE'

const revoked = new RevocationSet();
revoked.revoke(token);
revoked.isRevoked(token);        // true

canonicalizeToken(token + '\n');
// TokenIdentityError: The signature segment contains a line feed (U+000A) at index 127
// of the token, and whitespace is not part of the base64url alphabet. This matters more
// than it looks: Node's decoder skips whitespace anywhere in the input, so this string
// decodes to exactly the same bytes as the version without it and will verify
// identically, while every store keyed on the string sees a different credential ...

aliasCensus(token);
// { total: 74879n, verifying: 23n, perSegment: { header: 64n, payload: 47n, signature: 23n } }
```

Zero runtime dependencies. Node builtins only.

## Four strings, one signature, and only one of them is in your denylist

Base64url decoding ignores the unused low bits of the final character. A 32 byte HS256 signature encodes to 43 characters, and 43 characters carry 258 bits for 256 bits of signature, so the last character has two bits that belong to no byte. Four characters can sit there. All four decode to the same 32 bytes.

A JWS signature covers the ASCII of `header . payload`, not the signature segment. So changing the last character of the signature leaves the signing input untouched, the decoded signature bytes identical, and the token verifies exactly as before.

That is the whole bug. Revoke a token by storing the string, or a hash of the string, and an attacker who holds the revoked token changes one character and walks back in. The denylist holds one spelling and misses the other three. A 64 byte ES256 or Ed25519 signature is 86 characters with four slack bits, which is sixteen spellings rather than four.

The slack bits are only the first axis. Measured against Node 24:

```js
Buffer.from('QQ',    'base64url')  // <Buffer 41>  the canonical spelling
Buffer.from('QR',    'base64url')  // <Buffer 41>  slack bits set
Buffer.from('QQ=',   'base64url')  // <Buffer 41>  padding, which RFC 7515 forbids
Buffer.from('QQ==',  'base64url')  // <Buffer 41>  padded differently
Buffer.from('Q Q',   'base64url')  // <Buffer 41>  whitespace is skipped anywhere
Buffer.from('QQQQQ', 'base64url')  // same 3 bytes as 'QQQQ': a lone trailing
                                   // character completes no byte and is dropped
```

Node also reads `+` and `/` with the same table as `-` and `_`, and skips any character outside the alphabet wherever it appears. The sample token at the top of this file has 74879 strings that decode to its three byte sequences, 23 of which still verify against its key. Nothing in that count is exotic: a trailing newline from a copied header, a padded value from a store that round tripped through a standard base64 helper, a token pasted with a stray character. The accidental version and the deliberate version produce the same string.

None of this shows up in tests, because a test revokes exactly the string it minted.

Meanwhile the same slack exists in the header and payload segments. Those respellings do not verify, since they change the signing input, but they are still one credential wearing many names in every store that keys on the string before a signature is ever checked: the audit index, the failed attempt counter, the rate limiter. Each of those looks internally consistent while naming the credential differently from its neighbours.

## Masking the trailing bits is the obvious fix and it is not enough

Clear the slack bits of each final character and the first axis closes. Padding, the standard alphabet, whitespace and the dropped trailing character are all still open, and each one is a string that a lax decoder maps onto the same credential. There is a test in `test/aliases.test.ts` that builds exactly this partial fix and shows the spellings it still misses.

So the reader here does not rely on knowing every rule. It refuses non-canonical trailing bits, padding, whitespace, the standard alphabet, characters outside the alphabet and impossible segment lengths, each with its own message. Then it decodes the segment, re-encodes the bytes, and requires the result to equal the input character for character. The explicit rules produce a message a caller can act on. The round trip is the check whose correctness does not depend on that list being complete, which matters because every rule missing from the list is another spelling that slips into production silently.

## Refusing, not normalising

The tempting design is a function that maps any spelling to the canonical one, used everywhere including the authentication gate. That design has a hole.

Respelling the signature preserves verification. Respelling the header does not: it changes the signing input, so the token stops verifying, even though the decoded header bytes are identical. Now suppose the gate normalises. An attacker takes someone else's token, flips four unused bits in the header segment, and presents it. It cannot authenticate. But it normalises to the victim's canonical token, so any flow that says "revoke whatever was just presented" revokes a credential the attacker never held. Normalising at the gate turns a string that could not authenticate into a name for one that can.

`canonicalizeToken` therefore accepts only tokens that are already canonical, and every other entry point goes through it. Repair lives in `canonicalSpelling`, which reports every change it made, and its documented job is re-keying a store that was built on raw strings:

```ts
canonicalSpelling(' ' + token + '==\n').changes;
// [ 'Removed 2 whitespace or invisible characters, which a lenient decoder skips.',
//   'Removed 2 padding characters from the end of the signature segment, which RFC 7515
//    forbids in the compact serialization.' ]
```

Repair only removes spelling that a lenient decoder was going to discard, so it never changes the bytes a verifier would see. Anything that would change them, such as a character outside the alphabet, is refused rather than repaired: Node skips such a character and a browser rejects the whole string, and picking one of those answers would seed the migrated store with a spelling the other runtime never produces.

## The identity itself

Identity is a SHA-256 over the canonical segment bytes, domain separated and length framed:

```
sha256( len(domain) || domain || len(kind) || kind || len(f1) || f1 || len(f2) || f2 ... )
```

The domain label and the kind keep the three names for one credential apart, so a token id can never equal the signing input id of some other credential. The eight byte big endian length before every field is what stops the fields from running together. A period cannot appear in the base64url alphabet, so joining the three segments with one happens to be unambiguous, but the fields are not always segments: a purpose is an arbitrary caller string, and `sha256(purpose || id)` collides across purpose boundaries. Framing the whole structure the same way removes the class rather than the instance. `test/identity.test.ts` builds two genuinely different credentials whose concatenated segment bytes are identical, shows that a hash of the concatenation gives them one name, and shows that this module does not.

Purposes are mandatory and separate. The revocation set, the replay cache, the rate limiter and the audit index all want a name for the same credential, and if they share one string then an entry written by one answers a lookup made by another. `keyFor(identity, 'revocation')` and `keyFor(identity, 'rate-limit')` name the same credential without being interchangeable.

Ids carry a `tic1_` prefix. A stored key outlives the code that wrote it, so if the derivation ever changes the prefix changes with it, and a store holding both sees two different keys rather than silently treating an old name and a new one as the same credential.

An id is a hash of a token rather than the token, which is what makes it the value to put in a log line.

## Scanning agent transcripts

A token that an agent passed to a tool sits in the transcript afterwards: in an Anthropic `tool_use` input, a `tool_result`, an OpenAI `tool_calls[].function.arguments` string, or a line of a JSONL export. `findTokens` searches every string of any JSON value, so it needs no provider schema, and `redactTokens` returns a copy with each token replaced by its id.

```ts
import { findTokens, findTokensInJsonl, redactTokens } from 'token-identity-canon';

findTokens(request.messages);
// [ { path: '[1].content[1].input.headers.authorization', start: 7, end: 134,
//     canonical: true, id: 'tic1_...', signingInputId: 'tic1_...', alg: 'HS256' } ]

redactTokens(request).value;   // 'Bearer eyJ...' becomes 'Bearer [jws:tic1_...]'
findTokensInJsonl(exportText); // the same findings, each with a 1 based `line`
```

A finding carries ids and never the token, so it is safe to log. A padded or standard alphabet spelling is found too, reported with `canonical: false`, and redacts to the same text as the canonical one. A string shaped like a token that cannot be named is still reported and redacted, as `[jws:unidentified]`. Only strings that start with `eyJ` and have three segments are candidates, object keys are not searched, and a token split across two strings is not seen.

## Known limitations

**An identity is not a verification.** This module never looks at a key, never checks a signature, and does not reject `alg: none`. It answers "which credential is this string", which is a question worth answering before verification, since revocation and rate limiting run first. Deriving an identity says nothing about whether the token is authentic.

**The alias census is a floor, not a total.** It counts four axes: slack bits, padding, alphabet and the dropped trailing character. Whitespace is excluded because it can be inserted at any position any number of times, so the true family is unbounded. Characters outside the alphabet are excluded for the same reason.

**The census is measured against Node's decoder.** Other decoders are laxer in different places and stricter in others. The strict reader does not depend on this, since it accepts one spelling regardless of who is decoding, but the counts would differ elsewhere.

**A detached payload identity names less than you might expect.** With `allowDetachedPayload`, the payload segment is empty and contributes no bytes, so two detached tokens over different content share an identity if their headers and signatures match. Nothing here can see content it was not given.

**Header parameters are reported, not validated.** `alg` is required and must be a string, and `kid` and `typ` must be strings when present, because a verifier reading a non-string there either throws or coerces. Beyond that the header is not checked against any profile, and the payload is not parsed at all, since RFC 7797 allows a payload to be arbitrary octets.

**Two verifiers can still disagree about a token this module accepts.** Duplicate header members and a byte order mark are refused for exactly that reason, but the refusals cover the ambiguities that are visible in the encoding, not every difference between JOSE implementations.

## Test

```bash
npm install
npm test   # 137 tests: alias families measured against the platform decoder,
           # strict refusals, header ambiguity, identity framing, migration
```

## License

MIT
