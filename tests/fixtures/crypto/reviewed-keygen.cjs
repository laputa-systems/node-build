'use strict';
const assert = require('node:assert/strict');
const { generateKeyPair, generateKeyPairSync } = require('node:crypto');

let called = false;
const callback = () => { called = true; };
const unsupportedCurve = {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'elliptic curve is not supported by this Node.js build',
};
const unsupportedDh = {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'finite-field DH is not supported by this Node.js build',
};
assert.throws(() => generateKeyPair('ec', { namedCurve: 'secp256k1' }, callback), unsupportedCurve);
assert.throws(() => generateKeyPairSync('ec', { namedCurve: 'secp256k1' }), unsupportedCurve);
for (const group of ['modp0', 'modp14']) {
  assert.throws(() => generateKeyPair('dh', { group }, callback), unsupportedDh);
}
process.on('exit', () => assert.equal(called, false));
process.stdout.write('reviewed-retirement:keygen\n');
