'use strict';
const assert = require('assert');
const crypto = require('crypto');
const vectors = require('./rsa-exponent-window-vectors.json');
const message = Buffer.from('public exponent sliding window');
for (const { bits, pattern, publicKey, signature } of vectors) {
  const key = crypto.createPublicKey({ key: publicKey, format: 'jwk' });
  const sig = Buffer.from(signature, 'base64');
  assert(crypto.verify('sha256', message, key, sig), `${bits}/${pattern} valid signature`);
  sig[sig.length - 1] ^= 1;
  assert(!crypto.verify('sha256', message, key, sig), `${bits}/${pattern} invalid signature`);
}
console.log(`verified ${vectors.length} exponent vectors`);
