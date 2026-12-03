'use strict';
const crypto = require('node:crypto');
const reference = process.argv.includes('--reference');
const retired = ['sha224', 'SHA-224', 'RIPEMD160', 'sha512-224', 'sha512-256',
                 'blake2b512', 'blake2s256', 'sm3', 'sha3-256', 'sha3-384', 'sha3-512', 'md5-sha1',
                 '2.16.840.1.101.3.4.2.4', '1.3.36.3.2.1', '2.16.840.1.101.3.4.2.8',
                 'BLAKE2B-512', 'SHA2-224'];

function capture(fn) {
  try { return { value: fn() }; } catch (error) {
    return { code: error.code, message: error.message };
  }
}

const output = { compatible: [] };
if (!reference) {
  output.retired = [];
  for (const phase of ['cold', 'cached']) {
    if (phase === 'cached') crypto.getMacs();
    for (const algorithm of ['hmac', 'HMAC', 'hMaC']) {
      for (const digest of retired) {
        for (const key of [Buffer.alloc(0), crypto.createSecretKey(Buffer.from('key'))]) {
          output.retired.push({ phase, algorithm, digest, ...capture(() =>
            crypto.createMac(algorithm, key, { digest }).update('abc').final('hex')) });
        }
      }
    }
  }
}
for (const options of [
  {}, { digest: 'unknown' }, { digest: 'RSA-SHA256' }, { digest: 'RSA-SHA224' },
  { digest: '1.2.3.4.5' },
  { digest: 'unknown', iv: Buffer.alloc(0) },
  { digest: 'sha224', cipher: 'aes-128-cbc', iv: Buffer.alloc(0) },
  { digest: 'sha224', iv: Buffer.alloc(0) },
  { digest: 'sha224', customization: Buffer.alloc(0) },
  { digest: 'sha224', salt: Buffer.alloc(0) },
  { digest: 'sha224', outputLength: 0 }, { digest: null },
]) {
  output.compatible.push(capture(() => crypto.createMac('HMAC', Buffer.from('k'), options).final('hex')));
}
output.compatible.push(capture(() => crypto.createMac('not-a-mac', Buffer.alloc(0), { digest: 'sha256' })));
output.compatible.push(capture(() => crypto.createMac('HMAC', 'bad', { digest: 'sha224' })));
output.compatible.push(capture(() => crypto.createMac('cmac', Buffer.alloc(16), { cipher: 'aes-128-cbc' })
  .update('abc').final('hex')));
console.log(JSON.stringify(output));
