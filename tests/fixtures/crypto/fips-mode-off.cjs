'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Worker } = require('node:worker_threads');

process.noDeprecation = true;
assert.equal(crypto.getFips(), 0);
assert.equal(crypto.fips, 0);
for (const value of [false, 0, undefined, null, '']) {
  assert.equal(crypto.setFips(value), undefined);
  crypto.fips = value;
  assert.equal(crypto.getFips(), 0);
}
if (process.argv[2] === 'product') {
  for (const value of [true, 1, 'yes']) {
    assert.throws(() => crypto.setFips(value), {
      code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
      message: 'FIPS is not supported by this Node.js build',
    });
    assert.throws(() => { crypto.fips = value; }, { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
    assert.equal(crypto.getFips(), 0);
  }
}

const worker = new Worker(`
  const assert = require('node:assert/strict');
  const crypto = require('node:crypto');
  assert.equal(crypto.getFips(), 0);
  for (const value of [false, true]) {
    assert.throws(() => crypto.setFips(value), {
      name: 'TypeError',
      code: 'ERR_WORKER_UNSUPPORTED_OPERATION',
      message: 'Calling crypto.setFips() is not supported in workers',
    });
  }
`, { eval: true });
worker.on('exit', (code) => {
  assert.equal(code, 0);
  console.log('ok');
});
