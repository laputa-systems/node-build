'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const generate = promisify(crypto.generateKeyPair);

async function main() {
  for (const type of ['rsa', 'rsa-pss']) {
    for (const bits of [512, 1024, 2047]) {
      const options = { modulusLength: bits };
      const expected = { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' };
      assert.throws(() => crypto.generateKeyPairSync(type, options), expected);
      await assert.rejects(generate(type, options), expected);
    }
  }
  for (const [name, usage] of [['RSA-OAEP', 'decrypt'], ['RSA-PSS', 'sign'], ['RSASSA-PKCS1-v1_5', 'sign']]) {
    const algorithm = { name, modulusLength: 2047, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' };
    await assert.rejects(crypto.subtle.generateKey(algorithm, false, [usage]), error => {
      assert.equal(error.name, 'OperationError');
      assert.equal(error.cause.code, 'ERR_CRYPTO_UNSUPPORTED_OPERATION');
      return true;
    });
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
