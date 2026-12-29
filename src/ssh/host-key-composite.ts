import { concat, readUint32, toBufferSource } from './utils.ts';

export const COMPOSITE_HOST_KEY = 'ssh-mldsa44-ed25519';
export const P384_HOST_KEY = 'ssh-mldsa87-p384';
export type CompositeType = typeof COMPOSITE_HOST_KEY | typeof P384_HOST_KEY;
export function isComposite(type: string): type is CompositeType {
  return type === COMPOSITE_HOST_KEY || type === P384_HOST_KEY;
}

const encoder = new TextEncoder();
const prefix = encoder.encode('CompositeAlgorithmSignatures2025');
export const suites = {
  [COMPOSITE_HOST_KEY]: {
    ml: 'ML-DSA-44', pk: 1312, sig: 2420, label: encoder.encode('COMPSIG-MLDSA44-Ed25519-SHA512'),
    classic: { name: 'Ed25519' },
  },
  [P384_HOST_KEY]: {
    ml: 'ML-DSA-87', pk: 2592, sig: 4627, label: encoder.encode('COMPSIG-MLDSA87-ECDSA-P384-SHA512'),
    classic: { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' },
  },
} as const;

export function supportsCompositeHostKey(type: CompositeType = COMPOSITE_HOST_KEY): boolean {
  const subtle = globalThis.SubtleCrypto as (typeof SubtleCrypto & {
    supports?: (operation: string, algorithm: string | object) => boolean;
  }) | undefined;
  const { ml, classic } = suites[type];
  return typeof subtle?.supports === 'function' && subtle.supports('verify', ml)
    && subtle.supports('importKey', ml) && subtle.supports('verify', classic);
}

export async function compositeMessage(type: CompositeType, data: Uint8Array) {
  const digest = await crypto.subtle.digest('SHA-512', toBufferSource(data));
  return toBufferSource(concat(prefix, suites[type].label, Uint8Array.of(0), new Uint8Array(digest)));
}

// OpenSSH encodes P-384 scalars as positive SSH mpints, WebCrypto uses 48 bytes.
export function decodeScalars(bytes: Uint8Array, count: number) {
  const result = new Uint8Array(count * 48);
  let pos = 0;
  for (let i = 0; i < count; i++) {
    if (pos + 4 > bytes.length) throw new Error('Truncated P-384 integer');
    const size = readUint32(bytes, pos);
    pos += 4;
    if (!size || pos + size > bytes.length || bytes[pos] >= 128 ||
        (bytes[pos] === 0 && (size === 1 || bytes[pos + 1] < 128))) throw new Error('Invalid P-384 integer');
    const value = bytes.subarray(pos + (bytes[pos] === 0 ? 1 : 0), pos + size);
    if (value.length > 48) throw new Error('Oversized P-384 integer');
    result.set(value, (i + 1) * 48 - value.length);
    pos += size;
  }
  if (pos !== bytes.length) throw new Error('Trailing P-384 data');
  return result;
}

export function classicalPublic(type: CompositeType, key: Uint8Array) {
  const rest = key.subarray(suites[type].pk);
  if (type === P384_HOST_KEY) {
    // ssh-mldsa-ecdsa.c serializes Q as a nested SSH string.
    if (rest.length !== 101 || readUint32(rest, 0) !== 97 || rest[4] !== 4) throw new Error('Malformed composite P-384 point');
    return rest.subarray(4);
  }
  if (rest.length !== 32) throw new Error('Malformed composite Ed25519 key');
  return rest;
}

export async function verifyCompositeHostSignature(
  hostKey: Uint8Array, offset: number, signature: Uint8Array, exchangeHash: Uint8Array,
  type: CompositeType = COMPOSITE_HOST_KEY,
): Promise<boolean> {
  const { ml, pk, sig, label, classic } = suites[type];
  if (hostKey.length < offset + 4 || readUint32(hostKey, offset) !== hostKey.length - offset - 4 ||
      signature.length <= sig || (type === COMPOSITE_HOST_KEY && signature.length !== sig + 64)) {
    throw new Error('Malformed composite SSH host key or signature');
  }
  const key = hostKey.subarray(offset + 4);
  const point = classicalPublic(type, key);
  const tail = signature.subarray(sig);
  const raw = type === P384_HOST_KEY ? decodeScalars(tail, 2) : tail;
  const message = await compositeMessage(type, exchangeHash);
  const subtle = crypto.subtle;
  const mlKey = await subtle.importKey('raw-public' as 'raw', toBufferSource(key.subarray(0, pk)), ml, false, ['verify']);
  const ecKey = await subtle.importKey('raw', toBufferSource(point), classic, false, ['verify']);
  const mlAlgorithm = { name: ml, context: toBufferSource(label) };
  const [mlValid, ecValid] = await Promise.all([
    subtle.verify(mlAlgorithm, mlKey, toBufferSource(signature.subarray(0, sig)), message),
    subtle.verify(classic, ecKey, toBufferSource(raw), message),
  ]);
  return mlValid && ecValid;
}
