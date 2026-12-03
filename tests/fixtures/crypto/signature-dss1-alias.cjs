'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const rsa = crypto.createPrivateKey(fs.readFileSync(path.join(__dirname, '../test-key.pem')));
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
const message = Buffer.from('signature alias');
const stock = process.argv[2] === 'stock';
for (const alias of ['dss1', 'DSS1', 'dSs1']) {
  if (!stock) {
    assert.throws(() => crypto.createSign(alias), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
    assert.throws(() => crypto.createVerify(alias), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
    for (const key of [rsa, ec]) {
      assert.throws(() => crypto.sign(alias, message, key), { code: 'ERR_CRYPTO_INVALID_DIGEST' });
      assert.throws(() => crypto.verify(alias, message, crypto.createPublicKey(key), Buffer.alloc(1)),
                    { code: 'ERR_CRYPTO_INVALID_DIGEST' });
    }
    continue;
  }
  for (const key of [rsa, ec]) {
    const pub = crypto.createPublicKey(key);
    const signature = crypto.sign(alias, message, key);
    assert(crypto.verify('sha1', message, pub, signature));
    const streamed = crypto.createSign(alias).update(message).sign(key);
    assert(crypto.createVerify('sha1').update(message).verify(pub, streamed));
    assert(crypto.createVerify(alias).update(message).verify(pub, streamed));
    if (key === rsa) assert.deepEqual(signature, crypto.sign('sha1', message, key));
  }
}
console.log('dss1 signature policy passed');
