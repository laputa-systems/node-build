'use strict';
const fs = require('node:fs');
const { X509Certificate } = require('node:crypto');
const [mode, firstFile, secondFile] = process.argv.slice(2);
const firstPem = fs.readFileSync(firstFile);
const secondPem = fs.readFileSync(secondFile);
const firstDer = new X509Certificate(firstPem).raw;
let input;
switch (mode) {
  case 'pem': input = firstPem; break;
  case 'der': input = firstDer; break;
  case 'der-tail': input = Buffer.concat([firstDer, Buffer.from([0xff, 0])]); break;
  case 'der-two': input = Buffer.concat([firstDer, new X509Certificate(secondPem).raw]); break;
  case 'der-embedded-pem': input = Buffer.concat([firstDer, Buffer.from('\n'), secondPem]); break;
  case 'pem-two': input = Buffer.concat([firstPem, secondPem]); break;
  case 'pem-prefix': input = Buffer.concat([Buffer.from('prefix\n'), firstPem]); break;
  case 'pem-mismatch': input = Buffer.from(firstPem.toString().replace('-----END CERTIFICATE-----', '-----END OTHER-----')); break;
  default: throw new Error('unknown mode');
}
try {
  const cert = new X509Certificate(input);
  console.log(JSON.stringify({ raw: cert.raw.toString('hex'), subject: cert.subject, fingerprint256: cert.fingerprint256 }));
} catch (error) {
  console.log(JSON.stringify({ error: error.code }));
}
