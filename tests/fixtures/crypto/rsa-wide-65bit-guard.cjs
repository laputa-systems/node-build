'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const jwk = JSON.parse(fs.readFileSync(path.join(__dirname, 'rsa8256.65bit-exponent.jwk.json')));
const key = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
const pub = crypto.createPublicKey(key);
assert(pub.asymmetricKeyDetails.publicExponent >= (1n << 64n));
assert.equal(pub.export({ format: 'jwk' }).e, jwk.e);
const message = Buffer.from('public operation exponent limit');
const signature = crypto.sign('sha256', message, key);
assert.equal(crypto.verify('sha256', message, pub, signature), false);
assert.throws(() => crypto.publicEncrypt({ key: pub, oaepHash: 'sha256' }, message),
              { code: 'ERR_OSSL_RSA_BAD_E_VALUE' });
assert.throws(() => crypto.publicDecrypt(pub, signature), { code: 'ERR_OSSL_RSA_BAD_E_VALUE' });
console.log(signature.toString('base64'));
