'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const large = JSON.parse(fs.readFileSync(path.join(__dirname, 'rsa8192.unbalanced.jwk.json')));
const small = JSON.parse(fs.readFileSync(path.join(__dirname, 'rsa-legacy-keys.json')))
  .find((key) => key.bits === 1024).privateJwk;
const decode = (s) => BigInt('0x' + Buffer.from(s, 'base64url').toString('hex'));
const encode = (n) => {
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return Buffer.from(hex, 'hex').toString('base64url');
};
function inverse(a, b) {
  let [oldR, r, oldT, t] = [a, b, 1n, 0n];
  while (r) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldT, t] = [t, oldT - q * t];
  }
  assert.equal(oldR, 1n);
  return (oldT % b + b) % b;
}
function jwk(p, q) {
  const e = 65537n;
  const d = inverse(e, (p - 1n) * (q - 1n));
  return { kty: 'RSA', n: encode(p * q), e: encode(e), d: encode(d), p: encode(p), q: encode(q),
    dp: encode(d % (p - 1n)), dq: encode(d % (q - 1n)), qi: encode(inverse(q, p)) };
}
const p = decode(large.p);
const q = decode(small.q);
if (process.argv[2] === 'invalid') {
  const badCrt = jwk(p, q);
  badCrt.dp = encode(decode(badCrt.dp) ^ 2n);
  assert.throws(() => crypto.createPrivateKey({ key: badCrt, format: 'jwk' }));
  assert.throws(() => crypto.createPrivateKey({ key: jwk(p * 3n, q), format: 'jwk' }));
  console.log('invalid factors and CRT rejected');
} else {
  const message = Buffer.from('unequal RSA factors');
  for (const [name, a, b] of [['512', p, q], ['512-swapped', q, p], ['tiny', p, 3n], ['tiny-swapped', 3n, p],
    ['mr-boundary', p, 1031n], ['mr-boundary-swapped', 1031n, p]]) {
    const key = crypto.createPrivateKey({ key: jwk(a, b), format: 'jwk' });
    const publicKey = crypto.createPublicKey(key);
    const signature = crypto.sign('sha256', message, key);
    assert(crypto.verify('sha256', message, publicKey, signature));
    const encrypted = crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, message);
    assert.deepEqual(crypto.privateDecrypt({ key, oaepHash: 'sha256' }, encrypted), message);
    const der = key.export({ type: 'pkcs8', format: 'der' });
    const again = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    assert(crypto.verify('sha256', message, publicKey, crypto.sign('sha256', message, again)));
    console.log(name, key.asymmetricKeyDetails.modulusLength, signature.toString('base64'));
  }
}
