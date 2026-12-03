'use strict';
const assert = require('node:assert/strict');
const { generateKeyPair, generateKeyPairSync, createECDH } = require('node:crypto');
let called = false;
const expected = {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'finite-field DH is not supported by this Node.js build',
};
assert.throws(() => generateKeyPair('dh', { primeLength: 512 }, () => { called = true; }), expected);
assert.throws(() => generateKeyPairSync('dh', { primeLength: 512 }), expected);
const a = createECDH('prime256v1');
const b = createECDH('prime256v1');
a.generateKeys();
b.generateKeys();
assert.deepEqual(a.computeSecret(b.getPublicKey()), b.computeSecret(a.getPublicKey()));
process.on('exit', () => assert.equal(called, false));
process.stdout.write('reviewed-retirement:dh-async-keygen\n');
