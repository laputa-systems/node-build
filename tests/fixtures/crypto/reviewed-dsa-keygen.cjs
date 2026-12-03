'use strict';
const assert = require('node:assert/strict');
const { generateKeyPair } = require('node:crypto');
let called = false;
assert.throws(() => generateKeyPair('dsa', {
  modulusLength: 2048,
  divisorLength: 256,
}, () => { called = true; }), {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'DSA is not supported by this Node.js build',
});
process.on('exit', () => assert.equal(called, false));
process.stdout.write('reviewed-retirement:dsa-async-keygen\n');
