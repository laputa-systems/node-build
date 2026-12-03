'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const width = 1032;
const n = Buffer.alloc(width);
const e = Buffer.alloc(width);
n[0] = 0x80;
n[width - 1] = 3;
e[0] = 0x40;
e[width - 1] = 1;
const jwk = { kty: 'RSA', n: n.toString('base64url'), e: e.toString('base64url') };
const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
assert.equal(key.asymmetricKeyDetails.modulusLength, 8256);
assert.equal(key.asymmetricKeyDetails.publicExponent, BigInt('0x' + e.toString('hex')));
assert.equal(key.export({ format: 'jwk' }).e, jwk.e);
assert.throws(() => crypto.publicEncrypt({ key, oaepHash: 'sha256' }, Buffer.from('x')),
              { code: 'ERR_OSSL_RSA_BAD_E_VALUE' });
assert.equal(crypto.verify('sha256', Buffer.from('x'), key, Buffer.alloc(width)), false);
console.log(key.export({ type: 'spki', format: 'der' }).toString('base64'));
