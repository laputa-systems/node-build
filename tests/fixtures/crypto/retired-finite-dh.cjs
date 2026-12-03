'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const reference = process.argv[2];
const retired = { name: 'Error', code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'finite-field DH is not supported by this Node.js build' };
assert.throws(() => crypto.createDiffieHellman(2048), retired);
assert.throws(() => new crypto.DiffieHellman(2048), retired);
assert.throws(() => crypto.getDiffieHellman('modp14'), retired);
assert.throws(() => crypto.getDiffieHellman(null), retired);
assert.throws(() => crypto.generateKeyPairSync('dh', { group: 'modp14' }), retired);
assert.throws(() => crypto.generateKeyPair('dh', { group: 'modp14' }, () => {}), retired);
assert.throws(() => crypto.createDiffieHellman({}), { name: 'TypeError', code: 'ERR_INVALID_ARG_TYPE' });
assert.throws(() => crypto.createDiffieHellman(2048, 'buffer', {}),
              { name: 'TypeError', code: 'ERR_INVALID_ARG_TYPE' });
assert.throws(() => crypto.generateKeyPairSync('dh', {}), { name: 'TypeError', code: 'ERR_MISSING_OPTION' });
assert.throws(() => crypto.diffieHellman({}), { name: 'TypeError', code: 'ERR_INVALID_ARG_VALUE' });

const exported = execFileSync(reference, ['-e', `
  const c = require('node:crypto');
  const a = c.getDiffieHellman('modp14');
  const b = c.getDiffieHellman('modp14');
  a.generateKeys(); b.generateKeys();
  if (!a.computeSecret(b.getPublicKey()).equals(b.computeSecret(a.getPublicKey()))) throw Error('DH mismatch');
  process.stdout.write(JSON.stringify(c.generateKeyPairSync('dh', { group: 'modp14',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' } })));
`]);
const stockKeys = JSON.parse(exported);
for (const load of [() => crypto.createPublicKey(stockKeys.publicKey),
                    () => crypto.createPrivateKey(stockKeys.privateKey)]) assert.throws(load, {
  name: 'Error', code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'key algorithm is not supported by this Node.js build',
});

assert.equal(crypto.checkPrimeSync(Buffer.from([7])), true);
assert.equal(crypto.checkPrimeSync(Buffer.from([9])), false);
const a = crypto.createECDH('prime256v1');
const b = crypto.createECDH('prime256v1');
a.generateKeys(); b.generateKeys();
assert.deepEqual(a.computeSecret(b.getPublicKey()), b.computeSecret(a.getPublicKey()));
for (const type of ['ec', 'x25519']) {
  const options = type === 'ec' ? { namedCurve: 'prime256v1' } : {};
  const one = crypto.generateKeyPairSync(type, options);
  const two = crypto.generateKeyPairSync(type, options);
  assert.deepEqual(crypto.diffieHellman({ privateKey: one.privateKey, publicKey: two.publicKey }),
                   crypto.diffieHellman({ privateKey: two.privateKey, publicKey: one.publicKey }));
}

(async () => {
  assert.equal(await new Promise((resolve, reject) =>
    crypto.checkPrime(Buffer.from([7]), (error, result) => error ? reject(error) : resolve(result))), true);
  const a = crypto.generateKeyPairSync('x25519');
  const b = crypto.generateKeyPairSync('x25519');
  const result = await new Promise((resolve, reject) => crypto.diffieHellman(
    { privateKey: a.privateKey, publicKey: b.publicKey },
    (error, secret) => error ? reject(error) : resolve(secret)));
  assert.deepEqual(result, crypto.diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey }));
})().catch((error) => { console.error(error); process.exitCode = 1; });
