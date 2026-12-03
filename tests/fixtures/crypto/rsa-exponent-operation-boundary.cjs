'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
for (const bits of [3072, 3073]) {
  const width = Math.ceil(bits / 8);
  const n = Buffer.alloc(width);
  n[0] = 1 << ((bits - 1) % 8);
  n[width - 1] = 3;
  const e = Buffer.from('01000000000000000d', 'hex');
  const key = crypto.createPublicKey({ key: { kty: 'RSA', n: n.toString('base64url'), e: e.toString('base64url') }, format: 'jwk' });
  assert.equal(key.asymmetricKeyDetails.modulusLength, bits);
  assert.equal(key.asymmetricKeyDetails.publicExponent, (1n << 64n) + 13n);
  if (bits === 3072) {
    assert.equal(crypto.publicEncrypt({ key, oaepHash: 'sha256' }, Buffer.from('x')).length, width);
  } else {
    assert.throws(() => crypto.publicEncrypt({ key, oaepHash: 'sha256' }, Buffer.from('x')),
                  { code: 'ERR_OSSL_RSA_BAD_E_VALUE' });
    assert.equal(crypto.verify('sha256', Buffer.from('x'), key, Buffer.alloc(width)), false);
  }
}
console.log('public exponent boundary passed');
