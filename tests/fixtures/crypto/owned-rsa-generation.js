'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { promisify } = require('node:util');

async function main() {
  const message = Buffer.from('owned RSA generation');
  assert.throws(() => crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0 }), {
    name: 'Error', message: 'Key generation job failed',
  });
  for (const exponent of [1, 2, 4]) {
    assert.throws(() => crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: exponent }), {
      name: 'Error', code: 'ERR_OSSL_RSA_PUB_EXPONENT_OUT_OF_RANGE',
      message: 'error:020000B2:rsa routines::pub exponent out of range',
    });
  }
  await assert.rejects(promisify(crypto.generateKeyPair)('rsa', { modulusLength: 2048, publicExponent: 2 }), {
    name: 'Error', code: 'ERR_OSSL_RSA_PUB_EXPONENT_OUT_OF_RANGE',
  });
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2049, publicExponent: 3 });
  assert.equal(rsa.privateKey.asymmetricKeyDetails.modulusLength, 2049);
  assert.equal(rsa.privateKey.asymmetricKeyDetails.publicExponent, 3n);
  const belowBoundary = crypto.generateKeyPairSync('rsa', { modulusLength: 2051, publicExponent: 65535 });
  const atBoundary = crypto.generateKeyPairSync('rsa', { modulusLength: 2051, publicExponent: 65537 });
  assert.equal(belowBoundary.privateKey.asymmetricKeyDetails.modulusLength, 2051);
  assert.equal(atBoundary.privateKey.asymmetricKeyDetails.modulusLength, 2050);
  assert(crypto.verify('sha256', message, rsa.publicKey, crypto.sign('sha256', message, rsa.privateKey)));
  const ciphertext = crypto.publicEncrypt({ key: rsa.publicKey, oaepHash: 'sha256' }, message);
  assert.deepEqual(crypto.privateDecrypt({ key: rsa.privateKey, oaepHash: 'sha256' }, ciphertext), message);
  const pss = crypto.generateKeyPairSync('rsa-pss', {
    modulusLength: 2048, hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha384', saltLength: 32,
  });
  assert.equal(pss.privateKey.asymmetricKeyDetails.hashAlgorithm, 'sha256');
  assert.equal(pss.privateKey.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha384');
  assert.equal(pss.privateKey.asymmetricKeyDetails.saltLength, 32);
  assert(crypto.verify('sha256', message, pss.publicKey, crypto.sign('sha256', message, pss.privateKey)));
  const oversized = crypto.generateKeyPairSync('rsa-pss', {
    modulusLength: 2048, hashAlgorithm: 'sha256', saltLength: 1000000,
  });
  assert.equal(oversized.privateKey.asymmetricKeyDetails.saltLength, 1000000);
  assert.throws(() => crypto.sign('sha256', message, oversized.privateKey));
  const oversizedDer = oversized.privateKey.export({ type: 'pkcs8', format: 'der' });
  const oversizedImport = crypto.createPrivateKey({ key: oversizedDer, type: 'pkcs8', format: 'der' });
  assert.equal(oversizedImport.asymmetricKeyDetails.saltLength, 1000000);
  assert.throws(() => crypto.sign('sha256', message, oversizedImport));
  const asyncKeys = await promisify(crypto.generateKeyPair)('rsa', {
    modulusLength: 2051, publicExponent: 65539,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const imported = crypto.createPrivateKey({ key: asyncKeys.privateKey, type: 'pkcs8', format: 'der' });
  assert.equal(imported.asymmetricKeyDetails.modulusLength, 2050);
  assert.equal(imported.asymmetricKeyDetails.publicExponent, 65539n);
  const publicKey = crypto.createPublicKey({ key: asyncKeys.publicKey, type: 'spki', format: 'der' });
  assert(crypto.verify('sha256', message, publicKey, crypto.sign('sha256', message, imported)));
  const pair = await crypto.webcrypto.subtle.generateKey({
    name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([3]), hash: 'SHA-256',
  }, true, ['sign', 'verify']);
  const signature = await crypto.webcrypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, pair.privateKey, message);
  assert(await crypto.webcrypto.subtle.verify({ name: 'RSA-PSS', saltLength: 32 }, pair.publicKey, signature, message));
  console.log('owned RSA generation: ok');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
