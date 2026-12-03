'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { Worker, isMainThread, parentPort } = require('node:worker_threads');

const groups = {
  sha1: ['sha1', 'sha-1', 'RSA-SHA1', 'RSA-SHA1-2', 'sha1WithRSAEncryption', 'ssl3-sha1', 'dss1', 'DSS1', '1.3.14.3.2.26'],
  sha256: ['sha256', 'sha-256', 'sha2-256', 'RSA-SHA256', 'sha256WithRSAEncryption', '2.16.840.1.101.3.4.2.1'],
  sha384: ['sha384', 'sha-384', 'sha2-384', 'RSA-SHA384', 'sha384WithRSAEncryption', '2.16.840.1.101.3.4.2.2'],
  sha512: ['sha512', 'sha-512', 'sha2-512', 'RSA-SHA512', 'sha512WithRSAEncryption', '2.16.840.1.101.3.4.2.3'],
};
const reference = process.argv.includes('--reference');
const hex = (value) => Buffer.from(value).toString('hex');
async function run() {
  const result = {};
  const password = crypto.createSecretKey(Buffer.from('password'));
  for (const [canonical, names] of Object.entries(groups)) {
    const pb = hex(crypto.pbkdf2Sync('password', 'salt', 2, 32, canonical));
    const hk = hex(crypto.hkdfSync(canonical, 'password', 'salt', 'info', 32));
    result[canonical] = [pb, hk];
    for (const name of names) {
      assert.equal(hex(crypto.pbkdf2Sync('password', 'salt', 2, 32, name)), pb, name);
      assert.equal(hex(await promisify(crypto.pbkdf2)(Buffer.from('password'), 'salt', 2, 32, name)), pb, name);
      assert.equal(hex(crypto.hkdfSync(name, 'password', 'salt', 'info', 32)), hk, name);
      assert.equal(hex(await promisify(crypto.hkdf)(name, password, 'salt', 'info', 32)), hk, name);
    }
    const size = crypto.createHash(canonical).digest().length;
    assert.equal(crypto.hkdfSync(canonical, 'key', 'salt', '', 255 * size).byteLength, 255 * size);
    assert.throws(() => crypto.hkdfSync(canonical, 'key', 'salt', '', 255 * size + 1), { code: 'ERR_CRYPTO_INVALID_KEYLEN' });
  }
  for (const name of ['dSs1', 'DsS1']) {
    assert.equal(hex(crypto.pbkdf2Sync('password', 'salt', 2, 32, name)), result.sha1[0]);
    assert.equal(hex(crypto.hkdfSync(name, 'password', 'salt', 'info', 32)), result.sha1[1]);
    await assert.rejects(promisify(crypto.pbkdf2)('password', 'salt', 2, 32, name), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
    await assert.rejects(promisify(crypto.hkdf)(name, 'password', 'salt', 'info', 32), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
  }
  for (const name of ['not-a-digest', '1.2.840.113549.1.1.11']) {
    assert.throws(() => crypto.pbkdf2Sync('p', 's', 1, 16, name), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
    assert.throws(() => crypto.hkdfSync(name, 'p', 's', '', 16), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
  }
  if (!reference) {
    for (const name of ['sha224', 'sha3-256']) {
      assert.throws(() => crypto.pbkdf2Sync('p', 's', 1, 16, name), { code: 'ERR_OSSL_EVP_UNSUPPORTED' });
      assert.throws(() => crypto.hkdfSync(name, 'p', 's', '', 16), { code: 'ERR_OSSL_EVP_UNSUPPORTED' });
    }
  }
  for (const name of ['PBKDF2', 'HKDF']) {
    const key = await crypto.subtle.importKey('raw', Buffer.from('password'), name, false, ['deriveBits']);
    const params = name === 'PBKDF2' ? { name, hash: 'SHA-256', salt: Buffer.from('salt'), iterations: 2 } :
      { name, hash: 'SHA-256', salt: Buffer.from('salt'), info: Buffer.from('info') };
    assert.equal(hex(await crypto.subtle.deriveBits(params, key, 256)), result.sha256[name === 'PBKDF2' ? 0 : 1]);
  }
  return result;
}
if (!isMainThread) run().then((result) => parentPort.postMessage(result)).catch((error) => { throw error; });
else run().then((result) => {
  const worker = new Worker(__filename, { argv: reference ? ['--reference'] : [] });
  worker.once('message', (value) => assert.deepEqual(value, result));
  worker.once('exit', (code) => { assert.equal(code, 0); console.log(JSON.stringify(result)); });
}).catch((error) => { console.error(error); process.exitCode = 1; });
