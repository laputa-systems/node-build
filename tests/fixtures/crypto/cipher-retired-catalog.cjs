'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {retired, retiredGcm} = require('./cipher-retired-catalog.json');
const digest = crypto.createHash('sha256');
for (const [names, kind] of [[retired, 'retired'], [retiredGcm, 'gcm']]) {
  for (const name of names) for (const spelling of [name, name.toUpperCase()]) {
    for (const keyLength of [0, 16, 32]) for (const ivLength of [0, 1, 12, 16]) {
      for (const authTagLength of [undefined, 4, 16, 17]) {
        for (const create of [crypto.createCipheriv, crypto.createDecipheriv]) {
          let code, message;
          try {
            create(spelling, Buffer.alloc(keyLength), Buffer.alloc(ivLength),
                   authTagLength === undefined ? {} : {authTagLength});
            assert.fail('retired cipher was accepted');
          } catch (error) { code = error.code; message = error.message; }
          const expected = kind === 'retired' ? 'ERR_CRYPTO_UNSUPPORTED_OPERATION' :
            ivLength === 0 ? 'ERR_CRYPTO_INVALID_IV' : 'ERR_OSSL_EVP_UNSUPPORTED';
          assert.equal(code, expected, `${spelling} iv=${ivLength}`);
          digest.update(`${spelling}:${keyLength}:${ivLength}:${authTagLength}:${code}:${message}\n`);
        }
      }
    }
  }
}
for (const name of ['null', 'aes-128-cbc-hmac-sha1', 'aes-256-cbc-hmac-sha256',
                    'aes-128-cbc-hmac-sha256-etm', 'aes-192-ctr-fake', 'rc5', 'unknown']) {
  assert.throws(() => crypto.createCipheriv(name, Buffer.alloc(16), Buffer.alloc(16)),
                {code: 'ERR_CRYPTO_UNKNOWN_CIPHER'});
}
console.log(digest.digest('hex'));
