'use strict';
const assert = require('node:assert/strict');
const {subtle} = require('node:crypto');
const baseline = process.argv.includes('--baseline');
async function main() {
  const results = {};
  for (const name of ['AES-CBC', 'AES-GCM']) for (const bits of [128, 192, 256]) {
    if (!baseline && name === 'AES-GCM' && bits === 192) continue;
    const key = await subtle.importKey('raw', Buffer.alloc(bits / 8, 3), name, false, ['encrypt', 'decrypt']);
    for (const ivLength of (baseline ? [0, 1, 11, 12, 13, 15, 16, 17] : [name === 'AES-CBC' ? 16 : 12])) {
      for (const tagLength of (baseline && name === 'AES-GCM' ? [0, 1, 31, 32, 33, 64, 96, 104, 112, 120, 127, 128, 129] : [128])) {
        const alg = {name, iv: Buffer.alloc(ivLength, 5), tagLength, additionalData: Buffer.from('aad')};
        const label = `${name}:${bits}:${ivLength}:${tagLength}`;
        let expected;
        if (name === 'AES-CBC' && ivLength !== 16) {
          expected = ['OperationError', 'algorithm.iv must contain exactly 16 bytes', undefined];
        } else if (name === 'AES-GCM' && ![32, 64, 96, 104, 112, 120, 128].includes(tagLength)) {
          expected = ['OperationError', `${tagLength} is not a valid AES-GCM tag length`, undefined];
        } else if (name === 'AES-GCM' && ivLength === 0) {
          expected = ['OperationError', 'The operation failed for an operation-specific reason', 'ERR_CRYPTO_INVALID_IV'];
        } else if (name === 'AES-GCM' && (bits === 192 || ivLength !== 12)) {
          expected = ['OperationError', 'The operation failed for an operation-specific reason', 'ERR_OSSL_EVP_UNSUPPORTED'];
        } else if (name === 'AES-GCM' && tagLength !== 128) {
          expected = ['OperationError', 'The operation failed for an operation-specific reason', undefined];
        }
        let ciphertext;
        try {
          ciphertext = Buffer.from(await subtle.encrypt(alg, key, Buffer.from('owned AES differential')));
        } catch (error) {
          assert(expected, `${label} unexpectedly failed: ${error}`);
          assert.deepEqual([error.name, error.message, error.cause?.code], expected, label);
          results[label] = [error.name, error.message, error.cause?.code, error.cause?.message];
          continue;
        }
        assert.equal(expected, undefined, `${label} unexpectedly succeeded`);
        const plain = Buffer.from(await subtle.decrypt(alg, key, ciphertext));
        assert.equal(plain.toString(), 'owned AES differential');
        const wrong = Buffer.from(ciphertext); wrong[wrong.length - 1] ^= 1;
        await assert.rejects(subtle.decrypt(alg, key, wrong));
        results[label] = ciphertext.toString('hex');
      }
    }
  }
  if (baseline) for (const name of ['AES-CTR', 'AES-KW', 'AES-OCB']) {
    await assert.rejects(subtle.generateKey({name, length: 128}, true, ['encrypt']), (error) => {
      assert.equal(error.name, 'NotSupportedError');
      results[name] = [error.name, error.message];
      return true;
    });
  }
  console.log(JSON.stringify(results));
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
