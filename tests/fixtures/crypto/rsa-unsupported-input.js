'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
if (process.argv[2] === 'produce-pbe') {
  const fixture = fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-private.der'));
  const key = crypto.createPrivateKey({ key: fixture, format: 'der', type: 'pkcs1' });
  process.stdout.write(key.export({ type: 'pkcs8', format: 'pem', cipher: 'des-ede3-cbc', passphrase: 'pw' }));
} else if (process.argv[2] === 'produce-pss-sha3') {
  const der = fs.readFileSync(path.join(__dirname, 'stock-pss-mgf384.spki'));
  const oid = Buffer.from('0609608648016503040201', 'hex');
  const at = der.indexOf(oid);
  assert(at >= 0);
  der[at + oid.length - 1] = 8;
  process.stdout.write(der.toString('base64'));
} else if (process.argv[2] === 'reject-pss-sha3') {
  const der = Buffer.from(fs.readFileSync(0, 'utf8'), 'base64');
  assert.throws(() => crypto.createPublicKey({ key: der, format: 'der', type: 'spki' }));
} else if (process.argv[2] === 'produce-pss-trailing') {
  const fixture = fs.readFileSync(path.join(__dirname, 'stock-pss-mgf384.spki'));
  const der = Buffer.concat([fixture, Buffer.from([0])]);
  assert.equal(crypto.createPublicKey({ key: der, format: 'der', type: 'spki' }).asymmetricKeyType, 'rsa-pss');
  process.stdout.write(der.toString('base64'));
} else if (process.argv[2] === 'reject-pss-trailing') {
  const der = Buffer.from(fs.readFileSync(0, 'utf8'), 'base64');
  assert.throws(() => crypto.createPublicKey({ key: der, format: 'der', type: 'spki' }));
} else if (process.argv[2] === 'produce-trailing') {
  const fixture = fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-public.der'));
  const key = crypto.createPublicKey({ key: fixture, format: 'der', type: 'pkcs1' });
  process.stdout.write(Buffer.concat([key.export({ type: 'spki', format: 'der' }), Buffer.from([0])]).toString('base64'));
} else if (process.argv[2] === 'reject-trailing') {
  const der = Buffer.from(fs.readFileSync(0, 'utf8'), 'base64');
  assert.throws(() => crypto.createPublicKey({ key: der, format: 'der', type: 'spki' }));
} else if (process.argv[2] === 'reject-inconsistent') {
  const fixture = fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-private.der'));
  const key = crypto.createPrivateKey({ key: fixture, format: 'der', type: 'pkcs1' });
  const jwk = key.export({ format: 'jwk' });
  const coefficient = Buffer.from(jwk.qi, 'base64url');
  coefficient[0] ^= 1;
  jwk.qi = coefficient.toString('base64url');
  assert.throws(() => crypto.createPrivateKey({ key: jwk, format: 'jwk' }), { code: 'ERR_CRYPTO_INVALID_JWK' });
} else if (process.argv[2] === 'reject-pbe') {
  assert.throws(() => crypto.createPrivateKey({ key: fs.readFileSync(0), format: 'pem', passphrase: 'pw' }),
    { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
} else {
  throw new Error('unknown RSA conformance operation');
}
