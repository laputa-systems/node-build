'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
(async () => {
  const results = [];
  const listed = crypto.getHashes().some((name) => name.toLowerCase() === 'dss1');
  assert.equal(listed, false);
  results.push(['listed', listed]);
  for (const name of ['dss1', 'DSS1', 'dSs1', 'DsS1', 'sha1']) {
    results.push([name, 'createHash', crypto.createHash(name).update('data').digest('hex')]);
    results.push([name, 'hash', crypto.hash(name, 'data')]);
    results.push([name, 'hmac', crypto.createHmac(name, 'key').update('data').digest('hex')]);
  }
  await assert.rejects(crypto.subtle.digest('dss1', Buffer.from('data')), { name: 'NotSupportedError' });
  results.push(['subtle.digest', 'NotSupportedError']);
  console.log(JSON.stringify(results));
})().catch((error) => { console.error(error); process.exitCode = 1; });
