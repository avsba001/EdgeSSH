import assert from 'node:assert/strict';
import { createCipheriv, createHash } from 'node:crypto';
import { test } from 'node:test';
import { SSHAuth } from '../src/ssh/auth.ts';
import { bcryptPbkdf } from '../src/ssh/bcrypt-pbkdf.ts';
import { concat, encodeString as str, encodeUint32 as u32 } from '../src/ssh/utils.ts';

const name = 'ssh-mldsa44-ed25519';
const skip = !globalThis.SubtleCrypto?.supports?.('sign', 'ML-DSA-44');
const bytes = (s: string) => Buffer.from(s);
const b64 = (v: Uint8Array) => Buffer.from(v).toString('base64');

async function fixture() {
  const subtle = crypto.subtle;
  const ml = await subtle.generateKey('ML-DSA-44', true, ['sign', 'verify']);
  const ed = await subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pub = concat(new Uint8Array(await subtle.exportKey('raw-public', ml.publicKey)),
    new Uint8Array(await subtle.exportKey('raw', ed.publicKey)));
  const seeds = concat(new Uint8Array(await subtle.exportKey('raw-seed', ml.privateKey)),
    new Uint8Array(await subtle.exportKey('pkcs8', ed.privateKey)).slice(-32));
  const blob = concat(str(name), str(pub));
  async function pem(secret = seeds, outer = blob, pass = '') {
    const block = pass ? 16 : 8;
    const data = concat(u32(42), u32(42), str(name), str(pub), str(secret), str('test'));
    let section = concat(data, Uint8Array.from({ length: (block - data.length % block) % block }, (_, i) => i + 1));
    let opts = new Uint8Array(0);
    if (pass) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      opts = new Uint8Array(concat(str(salt), u32(4)));
      const key = await bcryptPbkdf(pass, salt, 48, 4);
      const cipher = createCipheriv('aes-256-ctr', key.slice(0, 32), key.slice(32));
      section = concat(cipher.update(section), cipher.final());
    }
    const raw = concat(bytes('openssh-key-v1\0'), str(pass ? 'aes256-ctr' : 'none'),
      str(pass ? 'bcrypt' : 'none'), str(opts), u32(1), str(outer), str(section));
    return '-----BEGIN OPENSSH PRIVATE KEY-----\n' + b64(raw) + '\n-----END OPENSSH PRIVATE KEY-----';
  }
  return { pem, blob, seeds, ml, ed };
}

test('composite userauth signs the exact SSH session and request with both keys', { skip }, async () => {
  const { pem, blob, ml, ed } = await fixture();
  const key = await pem();
  assert.deepEqual(await SSHAuth.publicKeyInfo(key), {
    publicKey: name + ' ' + b64(blob),
    fingerprint: 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/, ''),
  });
  const id = crypto.getRandomValues(new Uint8Array(32));
  const packet = await SSHAuth.buildPublicKeyAuthRequest('alice', key, id, ['ssh-ed25519', name]);
  const body = concat(Uint8Array.of(50), str('alice'), str('ssh-connection'), str('publickey'),
    Uint8Array.of(1), str(name), str(blob));
  const sig = packet.slice(-2484);
  assert.deepEqual(packet, concat(body, str(concat(str(name), str(sig)))));
  const context = bytes('COMPSIG-MLDSA44-Ed25519-SHA512');
  const message = Buffer.concat([bytes('CompositeAlgorithmSignatures2025'), context, Buffer.of(0),
    createHash('sha512').update(concat(str(id), body)).digest()]);
  assert.ok(await crypto.subtle.verify({ name: 'ML-DSA-44', context }, ml.publicKey, sig.slice(0, 2420), message));
  assert.ok(await crypto.subtle.verify('Ed25519', ed.publicKey, sig.slice(2420), message));
});

test('composite keychain import rejects malformed keys and either mismatched seed', { skip }, async () => {
  const { pem, seeds, blob } = await fixture();
  for (const i of [0, 32]) {
    const bad = seeds.slice();
    bad[i] ^= 1;
    await assert.rejects(SSHAuth.publicKeyInfo(await pem(bad)), /seeds do not match/);
  }
  await assert.rejects(SSHAuth.publicKeyInfo(await pem(seeds.slice(1))), /private key length/);
  await assert.rejects(SSHAuth.publicKeyInfo(await pem(seeds, blob.slice(1))), /mismatched composite public/);
});

test('bcrypt protected composite user keys work for import and login', { skip }, async () => {
  const { pem } = await fixture();
  const key = await pem(undefined, undefined, 'test-pass');
  await assert.rejects(SSHAuth.publicKeyInfo(key, 'wrong'), /Incorrect private key passphrase/);
  assert.deepEqual(await SSHAuth.publicKeyInfo(key, 'test-pass'), await SSHAuth.publicKeyInfo(await pem()));
  await SSHAuth.buildPublicKeyAuthRequest('alice', key, new Uint8Array(32), [], 'test-pass');
});
