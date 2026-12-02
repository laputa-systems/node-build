'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const seed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
const publicBytes = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
const signature = Buffer.from('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b', 'hex');
const privateDer = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
const publicDer = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), publicBytes]);
const privateKey = crypto.createPrivateKey({key: privateDer, format: 'der', type: 'pkcs8'});
const publicKey = crypto.createPublicKey({key: publicDer, format: 'der', type: 'spki'});
const rawPrivate = crypto.createPrivateKey({key: seed, format: 'raw-private', asymmetricKeyType: 'ed25519'});
const rawPublic = crypto.createPublicKey({key: publicBytes, format: 'raw-public', asymmetricKeyType: 'ed25519'});
assert.deepEqual(rawPrivate.export({format: 'raw-private'}), seed);
assert.deepEqual(rawPublic.export({format: 'raw-public'}), publicBytes);
assert.deepEqual(crypto.sign(null, Buffer.alloc(0), rawPrivate), signature);
assert.equal(crypto.verify(null, Buffer.alloc(0), rawPublic, signature), true);
assert.deepEqual(crypto.sign(null, Buffer.alloc(0), privateKey), signature);
assert.equal(crypto.verify(null, Buffer.alloc(0), publicKey, signature), true);
assert.deepEqual(crypto.sign(null, Buffer.alloc(0), {key: privateDer, format: 'der', type: 'pkcs8'}), signature);
assert.equal(crypto.verify(null, Buffer.alloc(0), {key: publicDer, format: 'der', type: 'spki'}, signature), true);
assert.equal(crypto.verify(null, Buffer.alloc(0), {key: privateDer, format: 'der', type: 'pkcs8'}, signature), true);
assert.equal(crypto.verify(null, Buffer.from('different'), publicKey, signature), false);
assert.deepEqual(privateKey.export({format: 'der', type: 'pkcs8'}), privateDer);
assert.deepEqual(publicKey.export({format: 'der', type: 'spki'}), publicDer);
for (const key of [privateKey, publicKey]) {
  const format = key.type === 'private' ? 'pkcs8' : 'spki';
  const create = key.type === 'private' ? crypto.createPrivateKey : crypto.createPublicKey;
  const pem = key.export({format: 'pem', type: format});
  assert.deepEqual(create(pem).export({format: 'der', type: format}), key.export({format: 'der', type: format}));
  assert.deepEqual(create({key: key.export({format: 'jwk'}), format: 'jwk'}).export({format: 'der', type: format}), key.export({format: 'der', type: format}));
}
assert.deepEqual(crypto.createPublicKey(privateKey).export({format: 'der', type: 'spki'}), publicDer);
for (const format of ['pem', 'der']) {
  for (const passphrase of ['', 'test-passphrase', Buffer.from([0, 1, 2, 255])]) {
    const encrypted = privateKey.export({format, type: 'pkcs8', cipher: 'aes-256-cbc', passphrase});
    const encryptedImport = crypto.createPrivateKey({key: encrypted, format, type: 'pkcs8', passphrase});
    assert.deepEqual(crypto.sign(null, Buffer.alloc(0), encryptedImport), signature);
  }
}
const generated = crypto.generateKeyPairSync('ed25519');
const msg = Buffer.from('normal interoperability');
assert.equal(crypto.verify(null, msg, generated.publicKey, crypto.sign(null, msg, generated.privateKey)), true);
for (const [name, value] of Object.entries({padding: 1, saltLength: 32, dsaEncoding: 'ieee-p1363', context: Buffer.from('x')})) {
  assert.equal(crypto.sign(null, msg, {key: generated.privateKey, [name]: value}).length, 64);
}

(async () => {
  const subtle = crypto.webcrypto.subtle;
  const privateCryptoKey = await subtle.importKey('pkcs8', privateDer, 'Ed25519', true, ['sign']);
  const publicCryptoKey = await subtle.importKey('spki', publicDer, 'Ed25519', true, ['verify']);
  const signed = await subtle.sign('Ed25519', privateCryptoKey, Buffer.alloc(0));
  assert.deepEqual(Buffer.from(signed), signature);
  assert.equal(await subtle.verify('Ed25519', publicCryptoKey, signature, Buffer.alloc(0)), true);
  assert.equal(await subtle.verify('Ed25519', publicCryptoKey, signature, Buffer.from('different')), false);
  assert.deepEqual(Buffer.from(await subtle.exportKey('pkcs8', privateCryptoKey)), privateDer);
  assert.deepEqual(Buffer.from(await subtle.exportKey('spki', publicCryptoKey)), publicDer);
  const generatedCryptoKeys = await subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const generatedSignature = await subtle.sign('Ed25519', generatedCryptoKeys.privateKey, msg);
  assert.equal(await subtle.verify('Ed25519', generatedCryptoKeys.publicKey, generatedSignature, msg), true);
})().catch((error) => {
  process.nextTick(() => { throw error; });
});
