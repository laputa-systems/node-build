'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const cases = [
  [undefined, 'ERR_INVALID_ARG_TYPE'],
  [{}, 'ERR_INVALID_ARG_TYPE'],
  [{ modulusLength: '1024' }, 'ERR_INVALID_ARG_TYPE'],
  [{ modulusLength: -1 }, 'ERR_OUT_OF_RANGE'],
  [{ modulusLength: 1024, divisorLength: '1' }, 'ERR_INVALID_ARG_TYPE'],
  [{ modulusLength: 1024, divisorLength: -1 }, 'ERR_OUT_OF_RANGE'],
  [{ modulusLength: 1024, publicKeyEncoding: 'bad' }, 'ERR_INVALID_ARG_VALUE'],
  [{ modulusLength: 1024 }, 'ERR_CRYPTO_UNSUPPORTED_OPERATION'],
  [{ modulusLength: 1024, divisorLength: 160 }, 'ERR_CRYPTO_UNSUPPORTED_OPERATION'],
];
for (const [options, code] of cases) {
  assert.throws(() => crypto.generateKeyPairSync('dsa', options), { code });
  assert.throws(() => crypto.generateKeyPair('dsa', options, () => {}), { code });
}
assert.throws(() => crypto.generateKeyPairSync('dsa', { modulusLength: 1024 }), {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'DSA is not supported by this Node.js build',
});
const accessed = [];
const options = {
  get publicKeyEncoding() { accessed.push('publicKeyEncoding'); },
  get privateKeyEncoding() { accessed.push('privateKeyEncoding'); },
  get modulusLength() { accessed.push('modulusLength'); return 1024; },
  get divisorLength() { accessed.push('divisorLength'); return 160; },
};
assert.throws(() => crypto.generateKeyPairSync('dsa', options), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
assert.deepEqual(accessed, ['publicKeyEncoding', 'privateKeyEncoding', 'modulusLength', 'divisorLength']);
assert.throws(() => crypto.generateKeyPair('dsa', { modulusLength: 1024 }, null),
              { code: 'ERR_INVALID_ARG_TYPE' });
const dir = path.join(__dirname, 'retired-keys');
const privateKey = fs.readFileSync(path.join(dir, 'dsa-private.pem'));
const publicKey = fs.readFileSync(path.join(dir, 'dsa-public.pem'));
for (const fn of [() => crypto.createPrivateKey(privateKey),
                  () => crypto.createPublicKey(publicKey),
                  () => crypto.createPublicKey(privateKey),
                  () => crypto.sign('sha256', Buffer.from('abc'), privateKey)]) {
  assert.throws(fn, { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
}
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const msg = Buffer.from('neighboring ECDSA remains supported');
const signature = crypto.sign('sha256', msg, { key: ec.privateKey, dsaEncoding: 'ieee-p1363' });
assert(crypto.verify('sha256', msg, { key: ec.publicKey, dsaEncoding: 'ieee-p1363' }, signature));
