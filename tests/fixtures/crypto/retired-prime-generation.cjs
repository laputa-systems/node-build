'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { promisify } = require('node:util');

async function main() {
  for (const args of [[], [32], [32, {}]]) {
    assert.throws(() => crypto.generatePrimeSync(...args), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
    assert.throws(() => crypto.generatePrime(...args), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  }
  const checkPrime = promisify(crypto.checkPrime);
  for (const [value, expected] of [[2n, true], [13n, true], [15n, false], [65537n, true]]) {
    assert.equal(crypto.checkPrimeSync(value), expected);
    assert.equal(await checkPrime(value, { checks: 1 }), expected);
  }
  assert.equal(crypto.checkPrimeSync(Buffer.from([0x0f])), false);
  assert.throws(() => crypto.checkPrimeSync(-1n), { code: 'ERR_OUT_OF_RANGE' });
  assert.throws(() => crypto.checkPrimeSync(13n, { checks: -1 }), { code: 'ERR_OUT_OF_RANGE' });
  assert.equal(crypto.randomBytes(32).length, 32);
  assert.equal((await promisify(crypto.randomBytes)(32)).length, 32);
  const bytes = Buffer.alloc(32);
  assert.equal(crypto.randomFillSync(bytes), bytes);
  assert.equal((await promisify(crypto.randomFill)(bytes)), bytes);
  assert(crypto.randomInt(100) < 100);
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const message = Buffer.from('prime generation retirement');
  const signature = crypto.sign('sha256', message, privateKey);
  assert(crypto.verify('sha256', message, publicKey, signature));
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
