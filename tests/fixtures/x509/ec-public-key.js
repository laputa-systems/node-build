'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const [certPath, keyPath, digest] = process.argv.slice(2);
const bytes = fs.readFileSync(certPath);
const original = new crypto.X509Certificate(bytes);
const privateKey = crypto.createPrivateKey(fs.readFileSync(keyPath));
const expected = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
const message = Buffer.from('owned certificate public key');
const signature = crypto.sign(digest, message, privateKey);
const results = [];
for (const input of [original.toString(), original.raw]) {
  const certificate = new crypto.X509Certificate(input);
  const key = certificate.publicKey;
  const exported = key.export({ format: 'der', type: 'spki' });
  let privateExport;
  let publicSign;
  try { key.export({ format: 'pem', type: 'pkcs8' }); } catch (error) { privateExport = error.code; }
  try { crypto.sign(digest, message, key); } catch (error) { publicSign = error.code; }
  results.push({
    type: key.type,
    algorithm: key.asymmetricKeyType,
    curve: key.asymmetricKeyDetails.namedCurve,
    matches: exported.equals(expected),
    verified: crypto.verify(digest, message, key, signature),
    rejectsWrongMessage: !crypto.verify(digest, Buffer.from('different'), key, signature),
    privateExport,
    publicSign,
    jwk: key.export({ format: 'jwk' }),
  });
}
process.stdout.write(JSON.stringify(results));
