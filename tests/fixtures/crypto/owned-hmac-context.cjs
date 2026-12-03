'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Worker, isMainThread, parentPort } = require('node:worker_threads');
const names = [
  'RSA-MD5', 'RSA-SHA1', 'RSA-SHA1-2', 'RSA-SHA256', 'RSA-SHA384', 'RSA-SHA512',
  'md5', 'md5WithRSAEncryption', 'dss1', 'DSS1', 'dSs1', 'sha-1', 'sha-256', 'sha-384', 'sha-512', 'sha1',
  'sha1WithRSAEncryption', 'sha2-256', 'sha2-384', 'sha2-512', 'sha256',
  'sha256WithRSAEncryption', 'sha384', 'sha384WithRSAEncryption', 'sha512',
  'sha512WithRSAEncryption', 'ssl3-md5', 'ssl3-sha1',
];
const reference = process.argv.includes('--reference');
async function run() {
  const result = {};
  for (const name of names) {
    for (const size of [0, 1, 64, 200]) {
      const key = Buffer.alloc(size, 0xaa);
      const mac = crypto.createHmac(name, key).update('a').update('bc');
      result[`${name}:${size}`] = mac.digest('hex');
      assert.equal(mac.digest('hex'), '');
      assert.equal(crypto.createHmac(name.toLowerCase(), crypto.createSecretKey(key))
        .update(Buffer.from('abc')).digest('hex'), result[`${name}:${size}`]);
    }
  }
  for (const [oid, canonical] of [['2.16.840.1.101.3.4.2.1', 'sha256'],
                                    ['1.3.14.3.2.26', 'sha1'],
                                    ['1.2.840.113549.2.5', 'md5'],
                                    ['2.16.840.1.101.3.4.2.2', 'sha384'],
                                    ['2.16.840.1.101.3.4.2.3', 'sha512']]) {
    assert.equal(crypto.createHmac(oid, Buffer.alloc(1, 0xaa)).update('abc').digest('hex'),
                 result[`${canonical}:1`]);
  }
  assert.throws(() => crypto.createHmac('not-a-digest', 'key'), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
  if (!reference) assert.throws(() => crypto.createHmac('sha3-256', 'key'), { code: 'ERR_OSSL_EVP_UNSUPPORTED' });
  for (const hash of ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']) {
    const key = await crypto.subtle.importKey('raw', Buffer.from('key'), { name: 'HMAC', hash }, false, ['sign', 'verify']);
    const data = Buffer.from('abc');
    const signature = await crypto.subtle.sign('HMAC', key, data);
    assert.equal(await crypto.subtle.verify('HMAC', key, signature, data), true);
    assert.equal(await crypto.subtle.verify('HMAC', key, signature, Buffer.from('abd')), false);
    result[`web:${hash}`] = Buffer.from(signature).toString('hex');
  }
  return result;
}
if (!isMainThread) run().then((result) => parentPort.postMessage(result)).catch((error) => { throw error; });
else run().then((result) => {
  const worker = new Worker(__filename, { argv: reference ? ['--reference'] : [] });
  worker.once('message', (value) => assert.deepEqual(value, result));
  worker.once('exit', (code) => { assert.equal(code, 0); console.log(JSON.stringify(result)); });
}).catch((error) => { console.error(error); process.exitCode = 1; });
