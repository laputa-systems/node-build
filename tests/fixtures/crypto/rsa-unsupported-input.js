'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
if (process.argv[2] === 'produce-pbe') {
  const fixture = fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-private.der'));
  const key = crypto.createPrivateKey({ key: fixture, format: 'der', type: 'pkcs1' });
  process.stdout.write(key.export({ type: 'pkcs8', format: 'pem', cipher: 'des-ede3-cbc', passphrase: 'pw' }));
} else if (process.argv[2] === 'produce-pss-sha1') {
  const der = fs.readFileSync(path.join(__dirname, 'stock-pss-mgf384.pk8'));
  assert.equal(der[7], 0x30);
  const end = 9 + der[8];
  const algorithm = Buffer.from('300d06092a864886f70d01010a3000', 'hex');
  const rewritten = Buffer.concat([der.subarray(0, 7), algorithm, der.subarray(end)]);
  rewritten.writeUInt16BE(rewritten.length - 4, 2);
  const key = crypto.createPrivateKey({ key: rewritten, format: 'der', type: 'pkcs8' });
  assert.equal(key.asymmetricKeyDetails.hashAlgorithm, 'sha1');
  assert(crypto.sign('sha1', Buffer.from('message'), key).length > 0);
  process.stdout.write(rewritten.toString('base64'));
} else if (process.argv[2] === 'reject-pss-sha1') {
  const der = Buffer.from(fs.readFileSync(0, 'utf8'), 'base64');
  const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  assert.equal(key.asymmetricKeyDetails.hashAlgorithm, 'sha1');
  assert.throws(() => crypto.sign('sha1', Buffer.from('message'), key));
  assert.throws(() => crypto.sign('sha256', Buffer.from('message'), key));
} else if (process.argv[2] === 'produce-pss-sha3') {
  const der = fs.readFileSync(path.join(__dirname, 'stock-pss-mgf384.spki'));
  const oid = Buffer.from('0609608648016503040201', 'hex');
  const at = der.indexOf(oid);
  assert(at >= 0);
  der[at + oid.length - 1] = 8;
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  assert.equal(key.asymmetricKeyDetails.hashAlgorithm, 'sha1');
  assert.equal(key.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha384');
  for (const hash of ['sha3-256', 'sha256', 'sha1']) {
    assert.throws(() => crypto.verify(hash, Buffer.from('message'), key, Buffer.alloc(256)),
                  { code: 'ERR_OSSL_INVALID_DIGEST' });
  }
  process.stdout.write(der.toString('base64'));
} else if (process.argv[2] === 'accept-pss-sha3') {
  const der = Buffer.from(fs.readFileSync(0, 'utf8'), 'base64');
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  assert.equal(key.asymmetricKeyDetails.hashAlgorithm, 'sha3-256');
  assert.equal(key.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha384');
  assert.equal(key.asymmetricKeyDetails.saltLength, 32);
  assert.equal(crypto.verify('sha3-256', Buffer.from('message'), key, Buffer.alloc(256)), false);
  assert.throws(() => crypto.verify('sha256', Buffer.from('message'), key, Buffer.alloc(256)),
                { code: 'ERR_OSSL_DIGEST_NOT_ALLOWED' });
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
} else if (process.argv[2] === 'encrypted-envelope') {
  function importDer(hex, passphrase) {
    return crypto.createPrivateKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'pkcs8', passphrase });
  }
  for (const envelope of ['3009300406022a03040100', '300b300406022a032403040100',
                          '300b300406022a032403020100']) {
    assert.throws(() => importDer(envelope), { code: 'ERR_MISSING_PASSPHRASE' });
    assert.throws(() => importDer(envelope, 'pw'), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  }
  for (const malformed of ['30053000040100', '3009300406022a80040100',
                           '300c300706022a03050100040100', '3006300406022a03']) {
    assert.throws(() => importDer(malformed), { code: 'ERR_INVALID_ARG_VALUE' });
  }
} else if (process.argv[2] === 'reject-pbe') {
  assert.throws(() => crypto.createPrivateKey({ key: fs.readFileSync(0), format: 'pem', passphrase: 'pw' }),
    { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
} else {
  throw new Error('unknown RSA conformance operation');
}
