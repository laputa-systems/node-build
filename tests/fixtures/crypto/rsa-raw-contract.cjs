'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
for (const bits of [2048, 2049]) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits, publicExponent: 3 });
  const width = Math.ceil(bits / 8);
  const modulus = Buffer.from(publicKey.export({ format: 'jwk' }).n, 'base64url');
  assert.equal(modulus.length, width);
  const input = Buffer.alloc(width);
  input[width - 1] = 42;
  const padding = crypto.constants.RSA_NO_PADDING;
  for (const [encode, decode, first, second] of [
    ['privateEncrypt', 'publicDecrypt', privateKey, publicKey],
    ['publicEncrypt', 'privateDecrypt', publicKey, privateKey],
  ]) {
    const encoded = crypto[encode]({ key: first, padding }, input);
    assert.equal(encoded.length, width);
    assert.deepEqual(crypto[decode]({ key: second, padding }, encoded), input);
    assert.deepEqual(crypto[decode]({ key: second, padding }, Buffer.alloc(1)), Buffer.alloc(width));
    if (decode === 'privateDecrypt') {
      assert.throws(() => crypto[decode]({ key: second, padding }, Buffer.alloc(0)),
                    { code: 'ERR_OSSL_RSA_DATA_TOO_SMALL' });
    } else {
      assert.deepEqual(crypto[decode]({ key: second, padding }, Buffer.alloc(0)), Buffer.alloc(width));
    }
    assert.throws(() => crypto[encode]({ key: first, padding }, Buffer.alloc(width - 1)),
                  { code: 'ERR_OSSL_RSA_DATA_TOO_SMALL_FOR_KEY_SIZE' });
    assert.throws(() => crypto[encode]({ key: first, padding }, Buffer.alloc(width + 1)),
                  { code: 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE' });
    assert.throws(() => crypto[decode]({ key: second, padding }, Buffer.alloc(width + 1)),
                  { code: 'ERR_OSSL_RSA_DATA_GREATER_THAN_MOD_LEN' });
    for (const [op, key] of [[encode, first], [decode, second]]) {
      for (const invalid of [modulus, Buffer.alloc(width, 255)]) {
        assert.throws(() => crypto[op]({ key, padding }, invalid),
                      { code: 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_MODULUS' });
      }
    }
  }
}
console.log('raw RSA contract passed');
