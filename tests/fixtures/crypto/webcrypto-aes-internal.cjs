'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const binding = require('internal/test/binding').internalBinding('crypto');
const {getKeyObjectHandle} = require('internal/crypto/keys');
const variants = Object.fromEntries(Object.entries(binding).filter(([name]) => name.startsWith('kKeyVariantAES_')));
for (const family of ['CTR', 'KW', 'OCB']) for (const bits of [128, 192, 256]) {
  const variant = binding[`kKeyVariantAES_${family}_${bits}`];
  if (variant === undefined) continue;
  const key = getKeyObjectHandle(crypto.createSecretKey(Buffer.alloc(bits / 8)));
  assert.throws(() => new binding.AESCipherJob(binding.kCryptoJobSync, binding.kWebCryptoCipherEncrypt,
                                              key, Buffer.alloc(16), variant, Buffer.alloc(16), 128, undefined),
                {code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'});
}
console.log(JSON.stringify(variants));
