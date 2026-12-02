'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const fixture = fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-private.der'));
const privateKey = crypto.createPrivateKey({ key: fixture, format: 'der', type: 'pkcs1' });
const publicKey = crypto.createPublicKey(privateKey);
const message = Buffer.from('cross-provider RSA conformance');
const label = Buffer.from('cross-provider label');
const digests = ['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512'];
const modes = [
  [crypto.constants.RSA_PKCS1_PADDING, undefined],
  [crypto.constants.RSA_PKCS1_PSS_PADDING, 0],
  [crypto.constants.RSA_PKCS1_PSS_PADDING, crypto.constants.RSA_PSS_SALTLEN_DIGEST],
  [crypto.constants.RSA_PKCS1_PSS_PADDING, crypto.constants.RSA_PSS_SALTLEN_MAX_SIGN],
];
if (process.argv[2] === 'produce') {
  const signatures = digests.flatMap((digest) => modes.map(([padding, saltLength]) =>
    crypto.sign(digest, message, { key: privateKey, padding, saltLength }).toString('base64')));
  const ciphertext = crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256', oaepLabel: label }, message);
  process.stdout.write(JSON.stringify({ signatures, ciphertext: ciphertext.toString('base64') }));
} else if (process.argv[2] === 'verify') {
  const data = JSON.parse(fs.readFileSync(0, 'utf8'));
  assert.equal(data.signatures.length, digests.length * modes.length);
  let i = 0;
  for (const digest of digests) {
    for (const [padding, saltLength] of modes) {
      const signature = Buffer.from(data.signatures[i++], 'base64');
      assert(crypto.verify(digest, message, { key: publicKey, padding, saltLength }, signature));
      signature[0] ^= 1;
      assert.equal(crypto.verify(digest, message, { key: publicKey, padding, saltLength }, signature), false);
    }
  }
  const result = crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha256', oaepLabel: label },
    Buffer.from(data.ciphertext, 'base64'));
  assert.deepEqual(result, message);
  process.stdout.write('cross-provider RSA passed\n');
} else {
  throw new Error('expected produce or verify');
}
