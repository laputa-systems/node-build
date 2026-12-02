'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
if (process.argv[2] === 'produce-pbe') {
  const fixture = fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-private.der'));
  const key = crypto.createPrivateKey({ key: fixture, format: 'der', type: 'pkcs1' });
  process.stdout.write(key.export({ type: 'pkcs8', format: 'pem', cipher: 'des-ede3-cbc', passphrase: 'pw' }));
} else if (process.argv[2] === 'produce-pss') {
  const { publicKey } = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048 });
  process.stdout.write(publicKey.export({ type: 'spki', format: 'pem' }));
} else if (process.argv[2] === 'reject-pbe') {
  assert.throws(() => crypto.createPrivateKey({ key: fs.readFileSync(0), format: 'pem', passphrase: 'pw' }),
    { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
} else if (process.argv[2] === 'reject-pss') {
  assert.throws(() => crypto.createPublicKey({ key: fs.readFileSync(0), format: 'pem' }),
    { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
} else {
  throw new Error('expected produce-pbe, produce-pss, reject-pbe, or reject-pss');
}
