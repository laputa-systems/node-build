'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const mode = process.argv[2];
const message = Buffer.from('restricted SHA3 PSS');
const key = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha3-256' });
if (mode === 'reference') {
  assert.equal(key.privateKey.asymmetricKeyDetails.hashAlgorithm, 'sha1');
  assert.equal(key.privateKey.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha1');
  assert.equal(key.privateKey.asymmetricKeyDetails.saltLength, 32);
  assert.throws(() => key.publicKey.export({ type: 'spki', format: 'der' }), {
    message: 'Failed to encode public key',
  });
  assert.throws(() => crypto.sign('sha3-256', message, key.privateKey), {
    code: 'ERR_OSSL_INVALID_DIGEST',
  });
} else {
  assert.equal(key.privateKey.asymmetricKeyDetails.hashAlgorithm, 'sha3-256');
  assert.equal(key.privateKey.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha3-256');
  assert.equal(key.privateKey.asymmetricKeyDetails.saltLength, 32);
  assert.throws(() => crypto.sign('sha256', message, key.privateKey));
  assert.throws(() => crypto.sign('sha1', message, key.privateKey));
  const signature = crypto.sign('sha3-256', message, key.privateKey);
  assert(crypto.verify('sha3-256', message, key.publicKey, signature));
  const spki = key.publicKey.export({ type: 'spki', format: 'der' });
  const imported = crypto.createPublicKey({ key: spki, type: 'spki', format: 'der' });
  assert.equal(imported.asymmetricKeyDetails.hashAlgorithm, 'sha3-256');
  assert(crypto.verify('sha3-256', message, imported, signature));
  assert.throws(() => crypto.verify('sha256', message, imported, signature));
  const mixed = crypto.generateKeyPairSync('rsa-pss', {
    modulusLength: 2048, hashAlgorithm: 'sha3-256', mgf1HashAlgorithm: 'sha3-384', saltLength: 32,
  });
  assert.equal(mixed.privateKey.asymmetricKeyDetails.hashAlgorithm, 'sha3-256');
  assert.equal(mixed.privateKey.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha3-384');
  const mixedSignature = crypto.sign('sha3-256', message, mixed.privateKey);
  const mixedSpki = mixed.publicKey.export({ type: 'spki', format: 'der' });
  const algorithm = Buffer.from(
    '303d06092a864886f70d01010a3030a00d300b0609608648016503040208' +
    'a11a301806092a864886f70d010108300b0609608648016503040209a203020120', 'hex',
  );
  assert(mixedSpki.includes(algorithm));
  const mixedPublic = crypto.createPublicKey({ key: mixedSpki, type: 'spki', format: 'der' });
  assert.equal(mixedPublic.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha3-384');
  assert(crypto.verify('sha3-256', message, mixedPublic, mixedSignature));
  assert.throws(() => crypto.sign('sha3-384', message, mixed.privateKey));
}
console.log(`sha3 pss ${mode}: ok`);
