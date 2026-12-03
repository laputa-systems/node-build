'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { internalBinding } = require('internal/test/binding');
const binding = internalBinding('crypto');
assert.equal(binding.getFipsCrypto(), 0);
assert.equal(binding.getFipsCryptoGeneration, undefined);
assert.equal(binding.setFipsCrypto, undefined);
assert.equal(binding.testFipsCrypto, undefined);
assert.equal(binding.setupFipsIndicatorChannel, undefined);
assert.throws(() => crypto.getFips(), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
assert.throws(() => crypto.setFips(1), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
assert.throws(() => crypto.fips, { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
assert.throws(() => { crypto.fips = 1; }, { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
assert.equal(crypto.createHash('sha256').update('abc').digest('hex'),
             'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
assert(crypto.getHashes().includes('sha256'));
assert(crypto.getCiphers().includes('aes-128-gcm'));
