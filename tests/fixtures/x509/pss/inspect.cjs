'use strict';
const { X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const pem = fs.readFileSync(process.argv[2]);
const raw = new X509Certificate(pem).raw;
const results = [];
for (const input of [pem, raw]) {
  const cert = new X509Certificate(input);
  const copy = structuredClone(cert);
  const key = cert.publicKey;
  results.push({
    subject: cert.subject,
    issuer: cert.issuer,
    serialNumber: cert.serialNumber,
    fingerprint256: cert.fingerprint256,
    raw: cert.raw.toString('base64'),
    pem: cert.toString(),
    signatureAlgorithm: cert.signatureAlgorithm,
    signatureAlgorithmOid: cert.signatureAlgorithmOid,
    signature: cert.signature.value.toString('base64'),
    tbs: cert.tbs.toString('base64'),
    keyType: key.asymmetricKeyType,
    keyDetails: key.asymmetricKeyDetails,
    key: key.export({ format: 'der', type: 'spki' }).toString('base64'),
    verifies: cert.verify(key),
    issued: cert.checkIssued(cert),
    legacy: cert.toLegacyObject(),
    cloned: copy.toLegacyObject(),
  });
}
process.stdout.write(JSON.stringify(results, (_, value) => typeof value === 'bigint' ? value.toString() : value));
