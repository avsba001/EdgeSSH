import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { SSHAuth } from '../src/ssh/auth.ts';
import { concat, encodeString } from '../src/ssh/utils.ts';

const tool = process.env.OPENSSH_107_KEYGEN;
for (const type of ['ssh-mldsa44-ed25519', 'ssh-mldsa87-p384']) {
  test(type + ' OpenSSH 10.7 import and RFC 4252 rawverify', { skip: tool ? false : 'Set OPENSSH_107_KEYGEN' }, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'edge-auth-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const file = join(dir, 'key');
    execFileSync(tool!, ['-q', '-t', type.slice(4), '-N', '', '-f', file]);
    const pem = readFileSync(file, 'utf8');
    const pub = readFileSync(file + '.pub', 'utf8').split(' ').slice(0, 2).join(' ');
    assert.equal((await SSHAuth.publicKeyInfo(pem)).publicKey, pub);
    const raw = Buffer.from(pem.split('\n').slice(1, -2).join(''), 'base64');
    const blob = Buffer.from(pub.split(' ')[1], 'base64');
    const seed = raw.lastIndexOf(blob) + blob.length + 4;
    for (const index of [raw.indexOf(blob) + type.length + 8, seed, seed + 38]) {
      const bad = Buffer.from(raw);
      bad[index] ^= 1;
      await assert.rejects(SSHAuth.publicKeyInfo('-----BEGIN OPENSSH PRIVATE KEY-----\n' +
        bad.toString('base64') + '\n-----END OPENSSH PRIVATE KEY-----'));
    }
    execFileSync(tool!, ['-q', '-p', '-a', '4', '-P', '', '-N', 'test', '-f', file]);
    const encrypted = readFileSync(file, 'utf8');
    await assert.rejects(SSHAuth.publicKeyInfo(encrypted, 'wrong'));
    const session = Buffer.from('session');
    const request = Buffer.from(await SSHAuth.buildPublicKeyAuthRequest('user', encrypted, session, [type], 'test'));
    const body = concat(Uint8Array.of(50), encodeString('user'), encodeString('ssh-connection'),
      encodeString('publickey'), Uint8Array.of(1), encodeString(type), encodeString(blob));
    assert.deepEqual(request.subarray(0, body.length), Buffer.from(body));
    assert.equal(request.readUInt32BE(body.length), request.length - body.length - 4);
    writeFileSync(file + '.sig', request.subarray(body.length + 4));
    execFileSync(tool!, ['-q', '-Y', 'rawverify', '-f', file + '.pub', '-s', file + '.sig'],
      { input: concat(encodeString(session), body) });
  });
}
