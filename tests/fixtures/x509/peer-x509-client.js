'use strict';
const tls = require('node:tls');
const assert = require('node:assert/strict');
const { Worker } = require('node:worker_threads');
const hostname = process.argv[3] || 'example.test';
const socket = tls.connect({ host: '127.0.0.1', port: Number(process.argv[2]), servername: hostname, rejectUnauthorized: false });
socket.on('secureConnect', () => {
  const cert = socket.getPeerX509Certificate();
  const fields = ['subject', 'issuer', 'subjectAltName', 'infoAccess', 'ca', 'validFrom', 'validTo', 'validFromDate', 'validToDate', 'fingerprint', 'fingerprint256', 'fingerprint512', 'keyUsage', 'serialNumber', 'raw', 'version', 'subjectName', 'issuerName', 'extensions', 'tbs', 'signature', 'signatureAlgorithm', 'signatureAlgorithmOid'];
  const pick = (value) => ({ ...Object.fromEntries(fields.map((field) => [field, value[field]])), pem: value.toString(), legacy: value.toLegacyObject() });
  const original = pick(cert);
  const cloned = pick(structuredClone(cert));
  assert.deepEqual(cloned, original);
  assert.equal(cert.checkHost(hostname), hostname);
  assert.equal(cert.checkHost('wrong.test'), undefined);
  const worker = new Worker(`
    const { parentPort, workerData } = require('node:worker_threads');
    const fields = ${JSON.stringify(fields)};
    parentPort.postMessage(JSON.stringify({ ...Object.fromEntries(fields.map((field) => [field, workerData[field]])), pem: workerData.toString(), legacy: workerData.toLegacyObject() }));
  `, { eval: true, workerData: cert });
  worker.once('message', (result) => {
    assert.equal(result, JSON.stringify(original));
    console.log(JSON.stringify(original));
    socket.end();
  });
  worker.once('error', (error) => { console.error(error); process.exitCode = 1; socket.destroy(); });
});
socket.on('error', (error) => { console.error(error); process.exitCode = 1; });
