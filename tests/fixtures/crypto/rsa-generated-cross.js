'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const message = Buffer.from('generated RSA-PSS cross-provider signature');
if (process.argv[2] === 'produce') {
  const key = crypto.generateKeyPairSync('rsa-pss', {
    modulusLength: 2049, publicExponent: 3,
    hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha384', saltLength: 32,
  });
  const der = key.publicKey.export({ format: 'der', type: 'spki' });
  const signature = crypto.sign('sha256', message, key.privateKey);
  process.stdout.write(JSON.stringify({ der: der.toString('base64'), signature: signature.toString('base64') }));
} else if (process.argv[2] === 'verify') {
  const value = JSON.parse(fs.readFileSync(0, 'utf8'));
  const publicKey = crypto.createPublicKey({ key: Buffer.from(value.der, 'base64'), format: 'der', type: 'spki' });
  const details = publicKey.asymmetricKeyDetails;
  assert.equal(details.modulusLength, 2049);
  assert.equal(details.publicExponent, 3n);
  assert.equal(details.hashAlgorithm, 'sha256');
  assert.equal(details.mgf1HashAlgorithm, 'sha384');
  assert.equal(details.saltLength, 32);
  assert(crypto.verify('sha256', message, publicKey, Buffer.from(value.signature, 'base64')));
  assert.throws(() => crypto.verify('sha384', message, publicKey, Buffer.from(value.signature, 'base64')));
  console.log('generated RSA-PSS exchange: ok');
} else {
  throw new Error('expected produce or verify');
}
