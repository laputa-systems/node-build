'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const readKey = (name) => fs.readFileSync(path.join(process.cwd(), 'test/fixtures/keys', name));
const unsupportedKey = {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'key algorithm is not supported by this Node.js build',
};
const unsupportedDh = {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'finite-field DH is not supported by this Node.js build',
};
assert.throws(() => crypto.createPrivateKey(readKey('dh_private.pem')), unsupportedKey);
assert.throws(() => crypto.createPublicKey(readKey('dh_public.pem')), unsupportedKey);
assert.throws(() => crypto.getDiffieHellman('modp5'), unsupportedDh);
assert.throws(() => crypto.createDiffieHellman(512), unsupportedDh);
assert.throws(() => crypto.generateKeyPairSync('dh', { group: 'modp5' }), unsupportedDh);
assert.throws(() => crypto.generateKeyPairSync('x448'), unsupportedKey);
assert.throws(() => crypto.createPrivateKey(readKey('x448_private.pem')), unsupportedKey);
assert.throws(() => crypto.createPublicKey(readKey('x448_public.pem')), unsupportedKey);
const alice = crypto.generateKeyPairSync('x25519');
const bob = crypto.generateKeyPairSync('x25519');
assert.deepEqual(crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey }),
                 crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey }));
process.stdout.write('reviewed-retirement:dh-stateless\n');
