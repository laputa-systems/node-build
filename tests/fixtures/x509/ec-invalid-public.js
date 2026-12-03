'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const cert = new crypto.X509Certificate(fs.readFileSync(process.argv[2]));
const der = Buffer.from(cert.raw);
const spki = cert.publicKey.export({ format: 'der', type: 'spki' });
const offset = der.indexOf(spki);
if (offset < 0) throw new Error('missing certificate SPKI');
// The all-zero point is not on P-256; leave the certificate structure intact.
der.fill(0, offset + spki.length - 64, offset + spki.length);
try {
  const invalid = new crypto.X509Certificate(der);
  void invalid.publicKey;
  console.log('accepted');
} catch (error) {
  console.log(error.code || error.name);
}
