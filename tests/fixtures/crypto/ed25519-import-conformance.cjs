'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const invalid = Buffer.alloc(32);
const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), invalid]);
const pem = `-----BEGIN PUBLIC KEY-----\n${der.toString('base64')}\n-----END PUBLIC KEY-----\n`;
const jwk = {kty: 'OKP', crv: 'Ed25519', x: invalid.toString('base64url')};
assert.throws(() => crypto.createPublicKey({key: der, format: 'der', type: 'spki'}));
assert.throws(() => crypto.createPublicKey(pem));
assert.throws(() => crypto.createPublicKey({key: jwk, format: 'jwk'}));
(async () => {
  const subtle = crypto.webcrypto.subtle;
  await assert.rejects(subtle.importKey('spki', der, 'Ed25519', true, ['verify']));
  await assert.rejects(subtle.importKey('raw', invalid, 'Ed25519', true, ['verify']));
  await assert.rejects(subtle.importKey('jwk', jwk, 'Ed25519', true, ['verify']));
})().catch((error) => {
  process.nextTick(() => { throw error; });
});
