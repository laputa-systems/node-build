'use strict';
const crypto = require('node:crypto');
const names = ['sha224', 'RSA-SHA224', 'sha3-256', 'sha3-384', 'sha3-512',
  '2.16.840.1.101.3.4.2.8', '2.16.840.1.101.3.4.2.9', '2.16.840.1.101.3.4.2.10',
  'ripemd160', 'blake2b512', 'sm3', 'shake128', 'md5-sha1', '1.2.840.113549.1.1.11', 'not-a-digest'];
const results = names.map((name) => {
  try {
    return [name, crypto.createHmac(name, 'key').update('data').digest('hex')];
  } catch (error) {
    return [name, error.code ?? null, error.message, error.library ?? null, error.reason ?? null];
  }
});
console.log(JSON.stringify(results));
