'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { internalBinding } = require('internal/test/binding');

assert.throws(() => crypto.secureHeapUsed(), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
assert.equal(internalBinding('crypto').secureHeapUsed, undefined);
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
for (let i = 0; i < 129; i++) assert.match(crypto.randomUUID(), uuid);
assert.match(crypto.randomUUID({ disableEntropyCache: true }), uuid);
