import { concat, encodeString, encodeUint32 } from '../ssh/utils.ts';
import { isComposite, P384_HOST_KEY, suites } from '../ssh/host-key-composite.ts';

function scalar(d: Uint8Array) {
  const start = d.findIndex(byte => byte !== 0);
  if (start < 0) throw new Error('Invalid P-384 private key');
  const value = d.subarray(start);
  return encodeString(value[0] >= 128 ? concat(Uint8Array.of(0), value) : value);
}

export async function generatePrivateKey(type = 'ssh-ed25519'): Promise<string> {
  if (type !== 'ssh-ed25519' && !isComposite(type)) throw new Error('Unsupported key type');
  const classic = isComposite(type) ? suites[type].classic : { name: 'Ed25519' };
  const pair = await crypto.subtle.generateKey(classic, true, ['sign', 'verify']) as CryptoKeyPair;
  const point = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const d = Uint8Array.from(atob(jwk.d!.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
  let seed: Uint8Array | undefined;
  try {
    if (!isComposite(type)) return serialize(type, point, concat(d, point));
    const subtle = crypto.subtle as unknown as {
      generateKey(name: string, extractable: boolean, usages: string[]): Promise<CryptoKeyPair>;
      exportKey(format: 'raw-public' | 'raw-seed', key: CryptoKey): Promise<ArrayBuffer>;
    };
    const ml = await subtle.generateKey(suites[type].ml, true, ['sign', 'verify']);
    seed = new Uint8Array(await subtle.exportKey('raw-seed', ml.privateKey));
    const publicKey = new Uint8Array(await subtle.exportKey('raw-public', ml.publicKey));
    const p384 = type === P384_HOST_KEY;
    return serialize(type, concat(publicKey, p384 ? encodeString(point) : point), concat(seed, p384 ? scalar(d) : d));
  } finally {
    d.fill(0);
    seed?.fill(0);
  }
}

function serialize(type: string, publicKey: Uint8Array, secret: Uint8Array): string {
  const blob = concat(encodeString(type), encodeString(publicKey));
  const check = crypto.getRandomValues(new Uint8Array(4));
  const body = concat(check, check, blob, encodeString(secret), encodeString('EdgeSSH'));
  secret.fill(0);
  const padding = Uint8Array.from({ length: (8 - body.length % 8) % 8 }, (_, index) => index + 1);
  const raw = concat(new TextEncoder().encode('openssh-key-v1\0'), encodeString('none'), encodeString('none'),
    encodeString(''), encodeUint32(1), encodeString(blob), encodeString(concat(body, padding)));
  const base64 = btoa(String.fromCharCode(...raw));
  body.fill(0);
  raw.fill(0);
  return ['-----BEGIN OPENSSH PRIVATE KEY-----', ...base64.match(/.{1,70}/g)!, '-----END OPENSSH PRIVATE KEY-----'].join('\n');
}
