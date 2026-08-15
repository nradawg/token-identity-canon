/**
 * Every refusal this module can make, and the exact prose it refuses with.
 *
 * The messages live here rather than at the throw sites because a message
 * is the whole product for a library like this one. A caller who gets
 * "invalid token" learns nothing and reaches for a lax decoder to make the
 * problem go away, which is the failure this module exists to prevent. A
 * caller who is told which character at which index is wrong, what a lax
 * decoder does with it, and how many other strings share the payload will
 * fix the producer instead.
 */

export type SegmentName = 'header' | 'payload' | 'signature';

export type TokenIdentityErrorCode =
  | 'notAString'
  | 'emptyToken'
  | 'wrongSegmentCount'
  | 'emptySegment'
  | 'whitespace'
  | 'padding'
  | 'wrongAlphabet'
  | 'illegalCharacter'
  | 'impossibleLength'
  | 'trailingBits'
  | 'roundTrip'
  | 'headerEncoding'
  | 'headerByteOrderMark'
  | 'headerJson'
  | 'headerShape'
  | 'duplicateHeaderKey'
  | 'missingAlg'
  | 'badArgument';

export interface TokenIdentityErrorDetails {
  /** Which of the three compact segments the problem is in, when it is in one. */
  readonly segment?: SegmentName;
  /** Zero based index into the whole token string, so the caller can point at it. */
  readonly position?: number;
}

export class TokenIdentityError extends Error {
  readonly code: TokenIdentityErrorCode;
  readonly segment: SegmentName | undefined;
  readonly position: number | undefined;

  constructor(
    code: TokenIdentityErrorCode,
    message: string,
    details: TokenIdentityErrorDetails = {},
  ) {
    super(message);
    this.name = 'TokenIdentityError';
    this.code = code;
    this.segment = details.segment;
    this.position = details.position;
  }
}

export function isTokenIdentityError(value: unknown): value is TokenIdentityError {
  return value instanceof TokenIdentityError;
}

/** Renders a code point the way a bug report should show it, never raw. */
export function describeCharacter(text: string, index: number): string {
  const point = text.codePointAt(index);
  if (point === undefined) return 'the end of the string';
  const hex = point.toString(16).toUpperCase().padStart(4, '0');
  const printable = point > 0x20 && point !== 0x7f && point < 0x80;
  const shown = printable ? `'${String.fromCodePoint(point)}'` : NAMED.get(point) ?? 'an unprintable character';
  return `${shown} (U+${hex})`;
}

const NAMED = new Map<number, string>([
  [0x09, 'a tab'],
  [0x0a, 'a line feed'],
  [0x0d, 'a carriage return'],
  [0x20, 'a space'],
  [0x0b, 'a vertical tab'],
  [0x0c, 'a form feed'],
  [0xa0, 'a no-break space'],
  [0x200b, 'a zero width space'],
  [0x200c, 'a zero width non-joiner'],
  [0x200d, 'a zero width joiner'],
  [0x2028, 'a line separator'],
  [0x2029, 'a paragraph separator'],
  [0xfeff, 'a byte order mark'],
]);

/** Describes a parsed JSON value in the grammar the messages are written in. */
export function describeValue(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'an array';
  switch (typeof value) {
    case 'string':
      return 'a string';
    case 'number':
      return 'a number';
    case 'boolean':
      return 'a boolean';
    case 'undefined':
      return 'undefined';
    default:
      return `a ${typeof value}`;
  }
}

export const messages = {
  notAString(actual: string): string {
    return (
      `A compact JWS must be given as a string, and this argument is ${actual}. ` +
      `Identity is derived from the exact characters of the token, so there is no ` +
      `meaningful coercion to apply here. Read the credential out of the ` +
      `Authorization header or the request body as a string and pass that.`
    );
  },

  emptyToken(): string {
    return (
      `The token is an empty string, which is not a compact JWS and cannot be given ` +
      `an identity. An empty string usually means a header was missing and something ` +
      `upstream substituted a default. Treat it as a missing credential and reject ` +
      `the request rather than looking it up in a revocation set, because every ` +
      `missing credential would otherwise share one identity.`
    );
  },

  wrongSegmentCount(count: number): string {
    const shape =
      count === 5
        ? `Five segments is the JWE compact serialization, which is encryption rather ` +
          `than a signature, and its segments are not the ones this module names. `
        : count < 3
          ? `Fewer than three segments usually means the token was truncated in ` +
            `transit or split on the wrong delimiter. `
          : `More than three segments usually means two credentials were concatenated ` +
            `or a payload containing a period was pasted in unencoded. `;
    return (
      `A compact JWS has exactly three segments separated by periods, and this token ` +
      `has ${count}. ${shape}` +
      `This module refuses to guess which parts were meant, because guessing produces ` +
      `an identity for a credential that no verifier will ever agree with. Fix the ` +
      `producer, or route this token to whatever handles the serialization it really is.`
    );
  },

  emptySegment(segment: SegmentName): string {
    const why =
      segment === 'signature'
        ? `An empty signature segment is the unsecured JWS form, which carries no ` +
          `proof of anything, so naming it as a credential invites something ` +
          `downstream to treat it as one. `
        : `An empty ${segment} segment cannot decode to a JOSE header, so the token ` +
          `is malformed rather than merely unusual. `;
    return (
      `The ${segment} segment is empty. ${why}` +
      `Reject this token at the edge instead of deriving an identity for it.`
    );
  },

  whitespace(token: string, index: number, segment: SegmentName): string {
    return (
      `The ${segment} segment contains ${describeCharacter(token, index)} at index ${index} ` +
      `of the token, and whitespace is not part of the base64url alphabet. This matters ` +
      `more than it looks: Node's decoder skips whitespace anywhere in the input, so this ` +
      `string decodes to exactly the same bytes as the version without it and will verify ` +
      `identically, while every store keyed on the string sees a different credential. ` +
      `A trailing line feed picked up from a copied header is the usual source. Strip it ` +
      `where you parse the header, before anything hashes, logs or denylists the value.`
    );
  },

  padding(token: string, index: number, segment: SegmentName): string {
    return (
      `The ${segment} segment contains a padding character '=' at index ${index} of the ` +
      `token. RFC 7515 requires the compact serialization to omit padding, and a lax ` +
      `decoder accepts the padded and unpadded spellings as the same bytes, so the two ` +
      `forms verify alike while a denylist holding one misses the other. Remove the ` +
      `padding at the producer. If this token came from a store you are migrating, run ` +
      `it through canonicalSpelling first and re-key the store on the result.`
    );
  },

  wrongAlphabet(token: string, index: number, segment: SegmentName, character: string): string {
    const replacement = character === '+' ? '-' : '_';
    return (
      `The ${segment} segment contains '${character}' at index ${index} of the token, which ` +
      `belongs to standard base64 rather than the base64url alphabet a JWS uses. Node ` +
      `decodes both alphabets with one table, so this string yields the same bytes as the ` +
      `spelling with '${replacement}' and verifies the same way, which quietly doubles the ` +
      `number of strings naming this credential for every such character. Encode with ` +
      `base64url at the producer, or migrate the value with canonicalSpelling.`
    );
  },

  illegalCharacter(token: string, index: number, segment: SegmentName): string {
    return (
      `The ${segment} segment contains ${describeCharacter(token, index)} at index ${index} ` +
      `of the token, which is not in the base64url alphabet. Node's decoder skips a character ` +
      `like this wherever it appears and returns the same bytes as the string without it, ` +
      `while a browser's atob rejects the whole string, so two services holding one token ` +
      `can disagree about whether it exists at all. Reject it here rather than resolving ` +
      `that disagreement by accident.`
    );
  },

  impossibleLength(segment: SegmentName, length: number): string {
    return (
      `The ${segment} segment is ${length} characters long, and a base64url segment can ` +
      `never have a length that leaves a remainder of one when divided by four: a single ` +
      `leftover character carries six bits, which is not enough to complete a byte. Node's ` +
      `decoder silently drops that leftover character, so this string decodes to the same ` +
      `bytes as the ${length - 1} character version, and sixty four different final ` +
      `characters produce sixty four spellings of one credential. The segment was almost ` +
      `certainly truncated or had a character appended. Do not trim it here, because the ` +
      `trimmed value is a guess at what was meant.`
    );
  },

  trailingBits(
    segment: SegmentName,
    character: string,
    index: number,
    slack: number,
    canonicalCharacter: string,
  ): string {
    const spellings = 1 << slack;
    return (
      `The final character of the ${segment} segment is '${character}' at index ${index} of ` +
      `the token, and it carries ${slack} low bits that are not part of any decoded byte. A ` +
      `canonical encoding leaves those bits zero, which would make the character ` +
      `'${canonicalCharacter}'. Decoders shift the extra bits off without looking at them, so ` +
      `${spellings} different final characters decode to identical bytes here. For a ` +
      `signature segment every one of them verifies against the same key, so a revocation ` +
      `set keyed on the token string holds one spelling and misses the other ` +
      `${spellings - 1}. Re-encode the segment from its bytes and use that spelling everywhere.`
    );
  },

  roundTrip(segment: SegmentName, canonical: string): string {
    return (
      `The ${segment} segment survived every individual check but does not equal the ` +
      `re-encoding of its own bytes, which is '${canonical}'. That means this module holds ` +
      `a rule that some decoder does not, or the reverse, and either way the string and ` +
      `the bytes disagree about what this credential is. This is the check that does not ` +
      `depend on the list of rules above being complete, so please report the token shape ` +
      `that produced it.`
    );
  },

  headerEncoding(): string {
    return (
      `The header segment decodes to bytes that are not valid UTF-8. A JOSE header must be ` +
      `UTF-8 encoded JSON. Lenient decoders replace each bad byte with U+FFFD, which maps ` +
      `many distinct byte strings onto one parsed header, so two services can read the same ` +
      `algorithm out of headers that are not the same bytes. Reject the token instead.`
    );
  },

  headerByteOrderMark(): string {
    return (
      `The header segment begins with a byte order mark. JSON parsers disagree about it: ` +
      `some strip it, some fail, and JSON.parse in Node fails. A header that one service ` +
      `parses and another rejects is a credential whose algorithm is a matter of opinion, ` +
      `so this module rejects it rather than choosing a side. Encode the header as UTF-8 ` +
      `with no byte order mark.`
    );
  },

  headerJson(detail: string): string {
    return (
      `The header segment does not parse as JSON (${detail}). A compact JWS whose header is ` +
      `not JSON is not a JWS, and giving it a credential identity would put a string that ` +
      `no verifier can read into a revocation set alongside real credentials. Check that ` +
      `the segment order is header, payload, signature and that nothing re-encoded the ` +
      `header on the way here.`
    );
  },

  headerShape(actual: string): string {
    return (
      `The header segment parses as JSON but is ${actual} rather than an object. RFC 7515 ` +
      `defines the JOSE header as a JSON object, and every header parameter this module or ` +
      `a verifier would read is a member of that object. Reject the token.`
    );
  },

  duplicateHeaderKey(key: string): string {
    return (
      `The header names the member "${key}" more than once. JSON.parse keeps the last ` +
      `occurrence, other parsers keep the first, and some reject the document, so two ` +
      `verifiers reading these exact bytes can disagree about which algorithm was declared. ` +
      `That is an ambiguity in the credential itself rather than in its spelling, and this ` +
      `module will not paper over it by picking a winner. Fix the producer so each header ` +
      `parameter appears once.`
    );
  },

  missingAlg(): string {
    return (
      `The header has no "alg" member, which RFC 7515 requires. Without it a verifier has ` +
      `to infer the algorithm from the key or the signature length, and inference is how ` +
      `algorithm confusion attacks start. This module reports "alg" alongside the identity ` +
      `so callers can pin it, and it will not report a credential whose declared algorithm ` +
      `does not exist.`
    );
  },

  memberType(name: string, actual: string): string {
    return (
      `The header member "${name}" is ${actual} rather than a string. RFC 7515 defines it as ` +
      `a string, and a verifier that compares it against an allowed list will either throw or ` +
      `coerce, which are two different security outcomes for the same bytes. Reject the token.`
    );
  },

  unrepairable(detail: string): string {
    return (
      `This string cannot be repaired into a canonical token: ${detail} Repair only removes ` +
      `spelling that a lenient decoder was going to ignore anyway, so it never changes the ` +
      `bytes a verifier would see. Anything that would change them is a different credential ` +
      `and has to be refused instead.`
    );
  },

  detachedPayload(): string {
    return (
      `The payload segment is empty. That is either a detached payload JWS, where the ` +
      `content is carried out of band, or a token that lost its payload in transit, and the ` +
      `two are indistinguishable from the string alone. They are not interchangeable: a ` +
      `verifier for one will reject the other. Pass allowDetachedPayload if your protocol ` +
      `really uses detached payloads, and understand that the identity then names the ` +
      `header and signature only, so two detached tokens over different content share it.`
    );
  },

  badPurpose(actual: string): string {
    return (
      `A derivation purpose must be a non-empty string, and this one is ${actual}. The ` +
      `purpose is what keeps the revocation key, the rate limit key and the audit key for ` +
      `one credential from being the same string, so an empty purpose would collapse them ` +
      `and let a revocation entry answer a rate limit lookup. Pass something stable and ` +
      `descriptive such as "revocation".`
    );
  },

  badLimit(actual: string): string {
    return (
      `The alias enumeration limit must be a non-negative safe integer, and this one is ` +
      `${actual}. The family of strings that decode to one token is far too large to ` +
      `materialise, which is why the limit is required rather than optional. Use ` +
      `aliasCount if you want the size of the family rather than its members.`
    );
  },
} as const;
