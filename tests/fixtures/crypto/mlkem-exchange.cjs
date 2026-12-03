'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const seed = Buffer.from(Array.from({length: 64}, (_, i) => i));
const privateKey = crypto.createPrivateKey({key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768'});
if (process.argv[2] === 'produce') {
  const {sharedKey, ciphertext} = crypto.encapsulate(crypto.createPublicKey(privateKey));
  const encryptedKey = privateKey.export({type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'fixture'});
  console.log(JSON.stringify({secret: sharedKey.toString('base64'), ciphertext: ciphertext.toString('base64'), encryptedKey}));
} else {
  const {secret, ciphertext, encryptedKey} = JSON.parse(fs.readFileSync(0, 'utf8'));
  const imported = crypto.createPrivateKey({key: encryptedKey, passphrase: 'fixture'});
  assert.deepEqual(crypto.decapsulate(imported, Buffer.from(ciphertext, 'base64')), Buffer.from(secret, 'base64'));
  console.log('cross-provider ML-KEM passed');
}
