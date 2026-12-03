'use strict';
const assert = require('node:assert/strict');
const {subtle} = require('node:crypto');
const baseline = process.argv.includes('--baseline');
async function main() {
  const results = {};
  for (const name of ['AES-CBC', 'AES-GCM']) for (const bits of [128, 192, 256]) {
    if (!baseline && name === 'AES-GCM' && bits === 192) continue;
    const key = await subtle.importKey('raw', Buffer.alloc(bits / 8, 3), name, false, ['encrypt', 'decrypt']);
    for (const ivLength of (baseline ? [0, 1, 12, 15, 16, 17] : [name === 'AES-CBC' ? 16 : 12])) {
      for (const tagLength of (baseline && name === 'AES-GCM' ? [32, 96, 128] : [128])) {
        const alg = {name, iv: Buffer.alloc(ivLength, 5), tagLength, additionalData: Buffer.from('aad')};
        const label = `${name}:${bits}:${ivLength}:${tagLength}`;
        try {
          const ciphertext = Buffer.from(await subtle.encrypt(alg, key, Buffer.from('owned AES differential')));
          const plain = Buffer.from(await subtle.decrypt(alg, key, ciphertext));
          assert.equal(plain.toString(), 'owned AES differential');
          const wrong = Buffer.from(ciphertext); wrong[wrong.length - 1] ^= 1;
          await assert.rejects(subtle.decrypt(alg, key, wrong));
          results[label] = ciphertext.toString('hex');
        } catch (error) {
          results[label] = [error.name, error.message, error.cause?.code, error.cause?.message];
          if (!baseline) throw error;
        }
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
