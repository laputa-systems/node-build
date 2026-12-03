'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const generate = promisify(crypto.generateKeyPair);
const message = Buffer.from('generated rsa oaep');
const label = Buffer.from('owned rsa');

function check({ publicKey, privateKey }) {
  assert.equal(publicKey.asymmetricKeyType, 'rsa');
  const ciphertext = crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256', oaepLabel: label }, message);
  assert.deepEqual(crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha256', oaepLabel: label }, ciphertext), message);
  assert.throws(() => crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha256', oaepLabel: Buffer.from('wrong') }, ciphertext));
  const signature = crypto.sign('sha256', message, privateKey);
  assert(crypto.verify('sha256', message, publicKey, signature));
  const recovered = crypto.privateEncrypt(privateKey, message);
  assert.deepEqual(crypto.publicDecrypt(publicKey, recovered), message);
}

async function main() {
  check(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }));
  check(crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 3 }));
  check(await generate('rsa', { modulusLength: 2048 }));
  const web = await crypto.webcrypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']);
  const encrypted = await crypto.webcrypto.subtle.encrypt({ name: 'RSA-OAEP', label }, web.publicKey, message);
  const decrypted = await crypto.webcrypto.subtle.decrypt({ name: 'RSA-OAEP', label }, web.privateKey, encrypted);
  assert.deepEqual(Buffer.from(decrypted), message);
  const pss = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha256', saltLength: 32 });
  const signature = crypto.sign('sha256', message, pss.privateKey);
  assert(crypto.verify('sha256', message, pss.publicKey, signature));
  assert.throws(() => crypto.publicEncrypt(pss.publicKey, message));
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
