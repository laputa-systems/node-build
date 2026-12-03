'use strict';
const crypto = require('node:crypto');
const results = [];
for (const name of ['dss1', 'DSS1', 'dSs1', 'DsS1', 'sha1', 'not-a-digest']) {
  for (const kind of ['hash', 'hmac']) {
    try {
      const hash = kind === 'hash' ? crypto.createHash(name) : crypto.createHmac(name, 'key');
      results.push([name, kind, hash.update('data').digest('hex')]);
    } catch (error) {
      results.push([name, kind, error.code ?? null, error.message]);
    }
  }
}
console.log(JSON.stringify(results));
