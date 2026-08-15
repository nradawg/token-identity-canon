import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { encodeCanonical } from '../src/index.js';

const utf8 = new TextEncoder();

export function segmentOf(text: string): string {
  return encodeCanonical(utf8.encode(text));
}

export function bytesSegment(bytes: Uint8Array): string {
  return encodeCanonical(bytes);
}

/**
 * Derived at run time rather than written as a literal, so nothing in this
 * repository ever looks like a credential to a secret scanner.
 */
export const fixtureKey: Buffer = createHash('sha256')
  .update('token-identity-canon fixture material')
  .digest();

export interface MintOptions {
  readonly header?: unknown;
  readonly payload?: unknown;
}

export const DEFAULT_HEADER = { alg: 'HS256', typ: 'JWT' };
export const DEFAULT_PAYLOAD = { sub: 'account-7', iat: 1700000000 };

/** A real HS256 token: the signature is a genuine MAC over the signing input. */
export function mint(options: MintOptions = {}): string {
  const header = segmentOf(JSON.stringify(options.header ?? DEFAULT_HEADER));
  const payload = segmentOf(JSON.stringify(options.payload ?? DEFAULT_PAYLOAD));
  const signingInput = `${header}.${payload}`;
  const mac = createHmac('sha256', fixtureKey).update(signingInput).digest();
  return `${signingInput}.${encodeCanonical(mac)}`;
}

/** A token whose three segments are exactly the bytes given. */
export function assemble(header: string, payloadBytes: Uint8Array, signatureBytes: Uint8Array): string {
  return `${segmentOf(header)}.${bytesSegment(payloadBytes)}.${bytesSegment(signatureBytes)}`;
}

/**
 * A verifier written the way real ones are: decode the signature with the
 * platform decoder, MAC the presented signing input, compare bytes.
 */
export function verifyHs256(token: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const signingInput = `${parts[0]}.${parts[1]}`;
  const presented = Buffer.from(parts[2] ?? '', 'base64url');
  const expected = createHmac('sha256', fixtureKey).update(signingInput).digest();
  if (presented.length !== expected.length) return false;
  return timingSafeEqual(presented, expected);
}

/** The three segment byte sequences as a lenient decoder sees them. */
export function laxBytes(token: string): string[] {
  return token.split('.').map((part) => Buffer.from(part, 'base64url').toString('hex'));
}

/** Signature bytes whose canonical encoding contains no '-' and no '_'. */
export function plainSignature(length: number): Uint8Array {
  for (let seed = 0; seed < 4096; seed++) {
    const bytes = createHash('sha512')
      .update(`plain-${length}-${seed}`)
      .digest()
      .subarray(0, length);
    const encoded = encodeCanonical(bytes);
    if (!encoded.includes('-') && !encoded.includes('_')) return new Uint8Array(bytes);
  }
  throw new Error('no swap-free signature found');
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
