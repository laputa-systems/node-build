'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');

async function main() {
  const equal = Buffer.from([0, 1, 2, 3]);
  const first = Buffer.from([9, 1, 2, 3]);
  const last = Buffer.from([0, 1, 2, 9]);
  const view = new DataView(Uint8Array.from([9, 0, 1, 2, 3, 9]).buffer, 1, 4);
  for (let i = 0; i < 50000; i++) {
    assert.equal(crypto.timingSafeEqual(equal, new Uint8Array([0, 1, 2, 3])), true);
    assert.equal(crypto.timingSafeEqual(equal, first), false);
    assert.equal(crypto.timingSafeEqual(equal, last), false);
  }
  assert.equal(crypto.timingSafeEqual(equal, view), true);
  assert.equal(crypto.timingSafeEqual(new ArrayBuffer(0), new Uint8Array(0)), true);
  assert.throws(() => crypto.timingSafeEqual(equal, Buffer.alloc(3)), {code: 'ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH'});
  assert.throws(() => crypto.timingSafeEqual('abcd', equal), {code: 'ERR_INVALID_ARG_TYPE'});
  assert.throws(() => crypto.timingSafeEqual(equal, null), {code: 'ERR_INVALID_ARG_TYPE'});
  assert.equal(crypto.createSecretKey(equal).equals(crypto.createSecretKey(equal)), true);
  assert.equal(crypto.createSecretKey(equal).equals(crypto.createSecretKey(first)), false);
  assert.equal(crypto.createSecretKey(equal).equals(crypto.createSecretKey(Buffer.alloc(3))), false);
  assert.equal(crypto.createSecretKey(Buffer.alloc(0)).equals(crypto.createSecretKey(Buffer.alloc(0))), true);
  const edKey = fs.readFileSync(process.argv[2]);
  const ed = crypto.createPrivateKey({key: edKey, format: 'der', type: 'pkcs8'});
  const edCopy = crypto.createPrivateKey({key: edKey, format: 'der', type: 'pkcs8'});
  const other = crypto.generateKeyPairSync('ed25519').privateKey;
  const pub = crypto.createPublicKey(ed);
  assert.equal(ed.equals(edCopy), true);
  assert.equal(ed.equals(other), false);
  assert.equal(pub.equals(crypto.createPublicKey(ed)), true);
  assert.equal(pub.equals(crypto.createPublicKey(other)), false);
  const subtle = crypto.webcrypto.subtle;
  const key = await subtle.importKey('raw', equal, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign', 'verify']);
  const message = Buffer.from('owned constant time comparison');
  const signature = new Uint8Array(await subtle.sign('HMAC', key, message));
  assert.equal(await subtle.verify('HMAC', key, signature, message), true);
  signature[0] ^= 1;
  assert.equal(await subtle.verify('HMAC', key, signature, message), false);
  assert.equal(await subtle.verify('HMAC', key, new Uint8Array(0), message), false);
  assert.equal(await subtle.verify('HMAC', key, signature.subarray(1), message), false);
  console.log('ok');
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
