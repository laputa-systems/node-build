'use strict';
const tls = require('node:tls');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { Worker } = require('node:worker_threads');
const socket = tls.connect({ host: '127.0.0.1', port: Number(process.argv[2]), servername: 'localhost', ca: fs.readFileSync(process.argv[3]) });
socket.on('secureConnect', () => {
  assert.equal(socket.authorized, true);
  const cert = socket.getPeerX509Certificate();
  const issuer = cert.issuerCertificate;
  assert.ok(issuer);
  assert.equal(cert.checkIssued(issuer), true);
  assert.equal(cert.checkHost('localhost'), 'localhost');
  const clone = structuredClone(cert);
  assert.ok(clone.issuerCertificate);
  assert.equal(clone.checkIssued(clone.issuerCertificate), true);
  const pick = (value) => ({ subject: value.subject, issuer: value.issuer, raw: value.raw.toString('hex'), ca: value.ca, fingerprint256: value.fingerprint256 });
  assert.deepEqual(pick(clone), pick(cert));
  assert.deepEqual(pick(clone.issuerCertificate), pick(issuer));
  const expected = JSON.stringify([pick(cert), pick(issuer)]);
  const worker = new Worker(`
    const { parentPort, workerData } = require('node:worker_threads');
    const pick = (value) => ({ subject: value.subject, issuer: value.issuer, raw: value.raw.toString('hex'), ca: value.ca, fingerprint256: value.fingerprint256 });
    parentPort.postMessage(JSON.stringify([pick(workerData), pick(workerData.issuerCertificate)]));
  `, { eval: true, workerData: cert });
  worker.once('message', (result) => {
    assert.equal(result, expected);
    console.log(expected);
    socket.end();
  });
  worker.once('error', (error) => { console.error(error); process.exitCode = 1; socket.destroy(); });
});
socket.on('error', (error) => { console.error(error); process.exitCode = 1; });
