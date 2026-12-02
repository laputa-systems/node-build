'use strict';
const tls = require('node:tls');
const assert = require('node:assert/strict');
const socket = tls.connect({ host: '127.0.0.1', port: Number(process.argv[2]), servername: 'example.test', rejectUnauthorized: false });
socket.on('secureConnect', () => {
  const cert = socket.getPeerX509Certificate();
  const fields = ['subject', 'issuer', 'subjectAltName', 'infoAccess', 'ca', 'validFrom', 'validTo', 'validFromDate', 'validToDate', 'fingerprint', 'fingerprint256', 'fingerprint512', 'keyUsage', 'serialNumber', 'raw', 'version', 'subjectName', 'issuerName', 'extensions', 'tbs', 'signature', 'signatureAlgorithm', 'signatureAlgorithmOid'];
  const pick = (value) => Object.fromEntries(fields.map((field) => [field, value[field]]));
  const original = pick(cert);
  const cloned = pick(structuredClone(cert));
  assert.deepEqual(cloned, original);
  assert.equal(cert.checkHost('example.test'), 'example.test');
  assert.equal(cert.checkHost('wrong.test'), undefined);
  console.log(JSON.stringify(original));
  socket.end();
});
socket.on('error', (error) => { console.error(error); process.exitCode = 1; });
