'use strict';
const crypto = require('node:crypto');

const cases = [
  ['invalid-one', { N: 1, r: 1, p: 1 }],
  ['invalid-power', { N: 3, r: 1, p: 1 }],
  ['invalid-overflow-order', { N: 4294967295, r: 4294967295, p: 4294967295 }],
  ['cost-limit', { N: 65536, r: 1, p: 1 }],
  ['parallel-limit', { N: 2, r: 1, p: 2 ** 30 }],
  ['buffer-limit', { N: 2, r: 1, p: 2 ** 24 }],
  ['memory-overflow', { N: 2 ** 31, r: 2 ** 31, p: 1, maxmem: Number.MAX_SAFE_INTEGER }],
  ['memory-limit', { N: 1024, r: 8, p: 1, maxmem: 2 ** 20 }],
  ['default-limit', { N: 2 ** 20, r: 8, p: 1 }],
  ['exact-limit-fail', { N: 1024, r: 8, p: 1, maxmem: 1051647 }],
  ['exact-limit-pass', { N: 1024, r: 8, p: 1, maxmem: 1051648 }],
  ['defaults-zero', { N: 0, r: 0, p: 0, maxmem: 0 }],
  ['default-exact-allowed', { N: 16384, r: 8, p: 1 }],
  ['default-too-large', { N: 32768, r: 8, p: 1 }],
  ['valid', { N: 16, r: 1, p: 1 }],
];

function run(name, options, asynchronous, length) {
  return new Promise(resolve => {
    try {
      if (asynchronous) {
        crypto.scrypt('pass', 'salt', length, options, (error, result) => {
          resolve({ name, asynchronous, length, value: result?.toString('hex'), code: error?.code, message: error?.message });
        });
      } else {
        const result = crypto.scryptSync('pass', 'salt', length, options);
        resolve({ name, asynchronous, length, value: result.toString('hex') });
      }
    } catch (error) {
      resolve({ name, asynchronous, length, code: error.code, message: error.message });
    }
  });
}

(async () => {
  const results = [];
  for (const [name, options] of cases) {
    for (const asynchronous of [false, true]) {
      results.push(await run(name, options, asynchronous, 0));
    }
  }
  for (const asynchronous of [false, true]) {
    results.push(await run('derive', { N: 16, r: 1, p: 1 }, asynchronous, 32));
  }
  console.log(JSON.stringify(results));
})().catch(error => { console.error(error); process.exitCode = 1; });
