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
const v1Body = Buffer.concat([Buffer.from('020100300506032b657004220420', 'hex'), seed]);
const v1 = Buffer.concat([Buffer.from([0x30, v1Body.length]), v1Body]);
const signature = crypto.sign(null, Buffer.of(1), crypto.createPrivateKey({ key: v1, format: 'der', type: 'pkcs8' }));
for (const key of [
  Buffer.concat([v1, Buffer.of(0xff)]),
  Buffer.concat([Buffer.of(0x30, 0x81, v1Body.length), v1Body]),
  Buffer.concat([Buffer.of(0x30, v1Body.length + 2), v1Body, Buffer.of(0xa0, 0)]),
  Buffer.concat([Buffer.of(0x30, v1Body.length + 2), v1Body.subarray(0, 10),
                 Buffer.of(0x24, 36, 4, 34), v1Body.subarray(12)]),
]) {
  const imported = crypto.createPrivateKey({ key, format: 'der', type: 'pkcs8' });
  assert.deepEqual(crypto.sign(null, Buffer.of(1), imported), signature);
}
for (const [version, extra] of [[0, validV2.subarray(-35)], [2, Buffer.alloc(0)]]) {
  const body = Buffer.from(v1Body);
  body[2] = version;
  const key = Buffer.concat([Buffer.of(0x30, body.length + extra.length), body, extra]);
  assert.throws(() => crypto.createPrivateKey({ key, format: 'der', type: 'pkcs8' }),
                { code: 'ERR_OSSL_ASN1_AUX_ERROR' });
}
const badAttributes = Buffer.concat([Buffer.of(0x30, v1Body.length + 3), v1Body, Buffer.of(0xa0, 1, 0)]);
assert.throws(() => crypto.createPrivateKey({ key: badAttributes, format: 'der', type: 'pkcs8' }));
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
