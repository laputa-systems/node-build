'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const fixture = JSON.parse(fs.readFileSync(process.argv[2]));
const original = new crypto.X509Certificate(Buffer.from(fixture.certificate, 'base64'));
const signature = Buffer.from(fixture.signature, 'base64');
const message = Buffer.from('certificate public key verification');
const results = [];
for (const input of [original.toString(), original.raw]) {
  const certificate = new crypto.X509Certificate(input);
  const key = certificate.publicKey;
  const options = key.asymmetricKeyType === 'rsa-pss' ? { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : key;
  let privateExport;
  let publicSign;
  try { key.export({ format: 'pem', type: 'pkcs8' }); } catch (error) { privateExport = error.code; }
  try { crypto.sign('sha256', message, key); } catch (error) { publicSign = error.code; }
  results.push({
    type: key.type,
    algorithm: key.asymmetricKeyType,
    details: key.asymmetricKeyDetails,
    spki: key.export({ format: 'der', type: 'spki' }).toString('base64'),
    verified: crypto.verify('sha256', message, options, signature),
    rejectsWrongMessage: !crypto.verify('sha256', Buffer.from('different'), options, signature),
    privateExport,
    publicSign,
  });
}
process.stdout.write(JSON.stringify(results, (_, value) => typeof value === 'bigint' ? value.toString() : value));
