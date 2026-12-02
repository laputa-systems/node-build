'use strict';

const assert = require('node:assert/strict');
const { internalBinding } = require('internal/test/binding');
const {
  Argon2Job,
  kCryptoJobAsync,
  kCryptoJobSync,
  kTypeArgon2id,
} = internalBinding('crypto');

const pass = Buffer.from('password');
const salt = Buffer.alloc(16, 0x02);
const shortSalt = Buffer.alloc(7, 0x02);
const empty = Buffer.alloc(0);
const badParams = [
  { name: 'lanes', lanes: 0, keylen: 32, memcost: 16, iter: 1,
    code: 'ERR_OSSL_INVALID_THREAD_POOL_SIZE', library: 'Provider routines', reason: /invalid thread pool size/ },
  { name: 'memory', lanes: 1, keylen: 32, memcost: 0, iter: 1,
    code: 'ERR_OSSL_INVALID_MEMORY_SIZE', library: 'Provider routines', reason: /invalid memory size/ },
  { name: 'iterations', lanes: 1, keylen: 32, memcost: 16, iter: 0,
    code: 'ERR_OSSL_INVALID_ITERATION_COUNT', library: 'Provider routines', reason: /invalid iteration count/ },
  { name: 'salt', lanes: 1, keylen: 32, memcost: 16, iter: 1, salt: shortSalt,
    code: 'ERR_OSSL_INVALID_SALT_LENGTH', library: 'Provider routines', reason: /invalid salt length/ },
  { name: 'output', lanes: 1, keylen: 1, memcost: 16, iter: 1,
    code: 'ERR_OSSL_INVALID_OUTPUT_LENGTH', library: 'Provider routines', reason: /invalid output length/ },
];
const diagnostics = [];

function assertError(err, { code, library, reason }) {
  assert.ok(err);
  assert.strictEqual(err.message, 'Argon2 derivation failed');
  assert.strictEqual(err.code, code);
  assert.strictEqual(err.library, library);
  assert.match(err.reason, reason);
  assert.ok(err.opensslErrorStack.some((message) => reason.test(message)),
            `did not find ${reason} in ${err.opensslErrorStack}`);
  return {
    message: err.message,
    code: err.code,
    library: err.library,
    reason: err.reason,
    opensslErrorStack: err.opensslErrorStack,
  };
}

function runSync(params) {
  const { lanes, keylen, memcost, iter } = params;
  const job = new Argon2Job(kCryptoJobSync, pass, params.salt ?? salt,
                            lanes, keylen, memcost, iter, empty, empty, kTypeArgon2id);
  return job.run();
}

function runAsync(params) {
  const { lanes, keylen, memcost, iter } = params;
  const job = new Argon2Job(kCryptoJobAsync, pass, params.salt ?? salt,
                            lanes, keylen, memcost, iter, empty, empty, kTypeArgon2id);
  return new Promise((resolve) => {
    job.ondone = (err, result) => resolve([err, result]);
    job.run();
  });
}

(async () => {
  for (const params of badParams) {
    const [syncError, syncResult] = runSync(params);
    diagnostics.push([params.name, 'sync', assertError(syncError, params)]);
    assert.strictEqual(syncResult, undefined);
    const [asyncError, asyncResult] = await runAsync(params);
    diagnostics.push([params.name, 'async', assertError(asyncError, params)]);
    assert.strictEqual(asyncResult, undefined);
  }

  for (const [name, params, expected] of [
    ['lanes outrank memory', { lanes: 0, memcost: 0, iter: 1 }, 'ERR_OSSL_INVALID_THREAD_POOL_SIZE'],
    ['iterations outrank lanes and memory', { lanes: 0, memcost: 0, iter: 0 }, 'ERR_OSSL_INVALID_ITERATION_COUNT'],
    ['iterations outrank memory', { lanes: 1, memcost: 0, iter: 0 }, 'ERR_OSSL_INVALID_ITERATION_COUNT'],
    ['memory outranks output', { lanes: 1, memcost: 0, iter: 1, keylen: 1 }, 'ERR_OSSL_INVALID_MEMORY_SIZE'],
    ['salt outranks other parameters', { lanes: 0, memcost: 0, iter: 0, keylen: 1, salt: shortSalt }, 'ERR_OSSL_INVALID_SALT_LENGTH'],
  ]) {
    const mixed = { lanes: 1, keylen: 32, memcost: 16, iter: 1, ...params };
    const expectedError = badParams.find(({ code }) => code === expected);
    const [syncError] = runSync(mixed);
    diagnostics.push([name, 'sync', assertError(syncError, expectedError)]);
    const [asyncError] = await runAsync(mixed);
    diagnostics.push([name, 'async', assertError(asyncError, expectedError)]);
  }

  const [syncError, syncResult] = runSync({ lanes: 0, keylen: 0, memcost: 0, iter: 0, salt: empty });
  assert.strictEqual(syncError, undefined);
  assert.ok(syncResult instanceof ArrayBuffer);
  assert.strictEqual(syncResult.byteLength, 0);
  const [asyncError, asyncResult] = await runAsync({ lanes: 0, keylen: 0, memcost: 0, iter: 0, salt: empty });
  assert.strictEqual(asyncError, undefined);
  assert.ok(asyncResult instanceof ArrayBuffer);
  assert.strictEqual(asyncResult.byteLength, 0);
  process.stdout.write(`${JSON.stringify(diagnostics)}\n`);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
