'use strict';
const c = require('node:crypto');
const names = ['sha1','SHA-1','1.3.14.3.2.26','RSA-SHA256','sha256WithRSAEncryption','2.16.840.1.101.3.4.2.1','sha384','sha512', 'md5','1.2.840.113549.2.5','sha224','RSA-SHA224','2.16.840.1.101.3.4.2.4','sha3-256','2.16.840.1.101.3.4.2.8','ripemd160','blake2b512','shake128','shake256','foo'];
names.push(...["RSA-RIPEMD160", "RSA-SHA224", "RSA-SHA3-224", "RSA-SHA512/224", "RSA-SHA512/256", "RSA-SM3", "blake2b-512", "blake2b512", "blake2s-256", "blake2s256", "id-rsassa-pkcs1-v1_5-with-sha3-224", "keccak-224", "keccak-256", "keccak-384", "keccak-512", "keccak-kmac-128", "keccak-kmac-256", "keccak-kmac128", "keccak-kmac256", "md5-sha1", "ripemd", "ripemd-160", "ripemd160", "ripemd160WithRSA", "rmd160", "sha-224", "sha-256/192", "sha-512/224", "sha-512/256", "sha2-224", "sha2-256/192", "sha2-512/224", "sha2-512/256", "sha224", "sha224WithRSAEncryption", "sha256-192", "sha3-224", "sha512-224", "sha512-224WithRSAEncryption", "sha512-256", "sha512-256WithRSAEncryption", "shake-128", "shake-256", "shake128", "shake256", "sm3", "sm3WithRSAEncryption", "2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.5", "2.16.840.1.101.3.4.2.6", "2.16.840.1.101.3.4.2.7", "2.16.840.1.101.3.4.2.11", "2.16.840.1.101.3.4.2.12", "1.2.156.10197.1.401", "1.3.36.3.2.1", "1.3.6.1.4.1.1722.12.2.1.16"]);
function errorFields(error) {
  return { name: error.name, message: error.message, keys: Object.keys(error),
           code: error.code, library: error.library, reason: error.reason,
           opensslErrorStack: error.opensslErrorStack };
}

function record(fn) {
  try {
    return { ok: Buffer.from(fn()).toString('hex') };
  } catch (error) {
    return errorFields(error);
  }
}
async function asyncResult(fn) {
  let before = true;
  try {
    return await new Promise((resolve) => {
      fn((error, output) => resolve({
        deferred: !before,
        ...(error ? errorFields(error)
                   : { ok: Buffer.from(output).toString('hex') }),
      }));
      before = false;
    });
  } catch (error) {
    return { thrown: true, ...errorFields(error) };
  }
}

(async () => {
  const out = [];
  for (const digest of names) {
    for (const length of [0, 1, 4080, 4081, 4090, 7140, 7141, 8160, 8161, 16320, 16321]) {
      if (length > 1 && !['md5', 'sha224', 'sha3-256', 'shake128', 'shake256', 'foo', 'sha256'].includes(digest)) continue;
      const hkdf = () => c.hkdfSync(digest, 'key', 'salt', 'info', length);
      const pbkdf2 = () => c.pbkdf2Sync('pass', 'salt', 2, length, digest);
      out.push([digest, length, record(hkdf), record(pbkdf2)]);
      if (length <= 1 || (['shake128', 'shake256'].includes(digest) && [4080, 4081, 8160, 8161].includes(length))) {
        out.push([digest, length, 'async-hk', await asyncResult((cb) => c.hkdf(digest, 'key', 'salt', 'info', length, cb))]);
        out.push([digest, length, 'async-pb', await asyncResult((cb) => c.pbkdf2('pass', 'salt', 2, length, digest, cb))]);
      }
    }
  }
  for (const algorithm of ['HKDF', 'PBKDF2']) {
    const key = await c.subtle.importKey('raw', Buffer.from('secret'), algorithm, false, ['deriveBits']);
    const options = algorithm === 'HKDF'
      ? { name: algorithm, hash: 'SHA-256', salt: Buffer.from('salt'), info: Buffer.from('info') }
      : { name: algorithm, hash: 'SHA-256', salt: Buffer.from('salt'), iterations: 2 };
    out.push([algorithm, 'webcrypto', Buffer.from(await c.subtle.deriveBits(options, key, 256)).toString('hex')]);
  }
  console.log(JSON.stringify(out));
})().catch((error) => { console.error(error); process.exitCode = 1; });
