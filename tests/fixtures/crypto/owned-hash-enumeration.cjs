'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Worker, isMainThread, parentPort } = require('node:worker_threads');

const aliases = [
  'RSA-MD5', 'RSA-SHA1', 'RSA-SHA1-2', 'RSA-SHA256', 'RSA-SHA3-256',
  'RSA-SHA3-384', 'RSA-SHA3-512', 'RSA-SHA384', 'RSA-SHA512',
  'id-rsassa-pkcs1-v1_5-with-sha3-256', 'id-rsassa-pkcs1-v1_5-with-sha3-384',
  'id-rsassa-pkcs1-v1_5-with-sha3-512', 'md5', 'md5WithRSAEncryption',
  'sha-1', 'sha-256', 'sha-384', 'sha-512', 'sha1', 'sha1WithRSAEncryption',
  'sha2-256', 'sha2-384', 'sha2-512', 'sha256', 'sha256WithRSAEncryption',
  'sha3-256', 'sha3-384', 'sha3-512', 'sha384', 'sha384WithRSAEncryption',
  'sha512', 'sha512WithRSAEncryption', 'ssl3-md5', 'ssl3-sha1',
];
const reference = process.argv.includes('--reference');
function run() {
  assert.equal(crypto.createHash('sha256').update('abc').digest('hex'),
               'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(crypto.hash('sha256', 'abc'),
               'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const names = crypto.getHashes();
  assert.deepEqual(reference ? names.filter((name) => aliases.includes(name)) : names, aliases);
  names.pop();
  assert(crypto.getHashes().includes('ssl3-sha1'));
  const result = {};
  for (const name of aliases) {
    result[name] = crypto.createHash(name).update('abc').digest('hex');
    assert.equal(crypto.hash(name, 'abc'), result[name]);
    const length = result[name].length / 2;
    assert.equal(crypto.hash(name.toUpperCase(), 'abc', { outputLength: length }), result[name]);
    const partial = crypto.createHash(name, { outputLength: length }).update('a');
    assert.equal(partial.copy().update('bc').digest('hex'), result[name]);
    assert.throws(() => partial.copy({ outputLength: length + 1 }),
                  { code: 'ERR_OSSL_EVP_NOT_XOF_OR_INVALID_LENGTH' });
    assert.equal(partial.update('bc').digest('hex'), result[name]);
    assert.throws(() => crypto.createHash(name, { outputLength: length + 1 }),
                  { code: 'ERR_OSSL_EVP_NOT_XOF_OR_INVALID_LENGTH' });
    assert.throws(() => crypto.hash(name, 'abc', { outputLength: length + 1 }),
                  { message: `Output length ${length + 1} is invalid for ${name}, which does not support XOF` });
  }
  assert.equal(result.md5, '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(result.sha1, 'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.equal(result.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(result['sha3-256'], '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
  assert.equal(crypto.createHmac('sha256', 'key').update('abc').digest('hex'),
               '9c196e32dc0175f86f4b1cb89289d6619de6bee699e4c378e68309ed97a1a6ab');
  assert.equal(crypto.pbkdf2Sync('password', 'salt', 1, 32, 'sha256').toString('hex'),
               '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
  for (const [oid, canonical] of [['2.16.840.1.101.3.4.2.1', 'sha256'],
                                    ['1.3.14.3.2.26', 'sha1'],
                                    ['1.2.840.113549.2.5', 'md5']]) {
    assert.equal(crypto.createHash(oid).update('abc').digest('hex'), result[canonical]);
    assert.equal(crypto.hash(oid, 'abc'), result[canonical]);
  }
  const hash = crypto.createHash('sha256').update('a');
  assert.equal(hash.copy().update('bc').digest('hex'), result.sha256);
  if (!reference) {
    for (const name of ['sha224', 'sha3-224', 'sha512-256', 'blake2b512']) {
      assert.throws(() => crypto.createHash(name), { code: 'ERR_OSSL_EVP_UNSUPPORTED' });
      assert.throws(() => crypto.hash(name, 'abc'), { code: 'ERR_OSSL_EVP_UNSUPPORTED' });
    }
    assert.throws(() => crypto.createHash('not-a-digest'), { message: 'Digest method not supported' });
    assert.throws(() => crypto.hash('not-a-digest', 'abc'), { message: 'Digest method not-a-digest is not supported' });
  }
  return result;
}
if (!isMainThread) {
  parentPort.postMessage(run());
} else {
  const result = run();
  const worker = new Worker(__filename, { argv: reference ? ['--reference'] : [] });
  worker.once('message', (value) => assert.deepEqual(value, result));
  worker.once('exit', (code) => { assert.equal(code, 0); console.log(JSON.stringify(result)); });
}
