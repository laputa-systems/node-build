'use strict';
const fs = require('node:fs');
const tls = require('node:tls');
const socket = tls.connect({ host: '127.0.0.1', port: Number(process.argv[2]), servername: 'localhost', ca: fs.readFileSync(process.argv[3]), rejectUnauthorized: false });
socket.on('secureConnect', () => {
  const fields = ['subject', 'issuer', 'subjectaltname', 'infoAccess', 'ca', 'modulus', 'exponent', 'pubkey', 'bits', 'valid_from', 'valid_to', 'fingerprint', 'fingerprint256', 'fingerprint512', 'ext_key_usage', 'serialNumber', 'raw', 'asn1Curve', 'nistCurve'];
  const pick = (cert) => Object.fromEntries(fields.map((field) => [field, cert[field]]));
  console.log(JSON.stringify([socket.authorized, pick(socket.getPeerCertificate()), pick(socket.getPeerCertificate(true))]));
  socket.end();
});
socket.on('error', (error) => { console.error(error); process.exitCode = 1; });
