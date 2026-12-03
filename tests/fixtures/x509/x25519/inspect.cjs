'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const pem = fs.readFileSync(process.argv[2]);
const privateKey = crypto.createPrivateKey(fs.readFileSync(process.argv[3]));
const raw = new crypto.X509Certificate(pem).raw;
const results = [];
for (const input of [pem, raw]) {
  const cert = new crypto.X509Certificate(input);
  const copy = structuredClone(cert);
  const key = cert.publicKey;
  const legacy = cert.toLegacyObject();
  const cloned = copy.toLegacyObject();
  for (const object of [legacy, cloned]) {
    for (const field of ['pubkey', 'bits', 'exponent', 'asn1Curve', 'nistCurve']) assert.equal(object[field], undefined);
  }
  const peer = crypto.generateKeyPairSync('x25519');
  assert.deepEqual(crypto.diffieHellman({privateKey: peer.privateKey, publicKey: key}),
                   crypto.diffieHellman({privateKey, publicKey: peer.publicKey}));
  results.push({subject: cert.subject, issuer: cert.issuer, serialNumber: cert.serialNumber,
    fingerprint256: cert.fingerprint256, raw: cert.raw.toString('base64'), pem: cert.toString(),
    signatureAlgorithm: cert.signatureAlgorithm, signatureAlgorithmOid: cert.signatureAlgorithmOid,
    signature: cert.signature.value.toString('base64'), tbs: cert.tbs.toString('base64'),
    keyType: key.asymmetricKeyType, keyDetails: key.asymmetricKeyDetails,
    key: key.export({format: 'der', type: 'spki'}).toString('base64'), legacy, cloned});
}
process.stdout.write(JSON.stringify(results));
