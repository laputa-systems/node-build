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
const seed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
const publicKey = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
const prefix = Buffer.from('020101300506032b657004220420', 'hex');
function privateV2(publicBytes) {
  const body = Buffer.concat([prefix, seed, Buffer.from('812100', 'hex'), publicBytes]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}
const validV2 = privateV2(publicKey);
assert.equal(crypto.createPrivateKey({key: validV2, format: 'der', type: 'pkcs8'}).asymmetricKeyType, 'ed25519');
const mismatch = Buffer.from(publicKey);
mismatch[0] ^= 1;
assert.throws(() => crypto.createPrivateKey({key: privateV2(mismatch), format: 'der', type: 'pkcs8'}));

(async () => {
  const subtle = crypto.webcrypto.subtle;
  await assert.rejects(subtle.importKey('spki', der, 'Ed25519', true, ['verify']));
  await assert.rejects(subtle.importKey('raw', invalid, 'Ed25519', true, ['verify']));
  await assert.rejects(subtle.importKey('jwk', jwk, 'Ed25519', true, ['verify']));
})().catch((error) => {
  process.nextTick(() => { throw error; });
});
