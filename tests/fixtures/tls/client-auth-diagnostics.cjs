'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const fixtures = process.argv[2];
const load = (name) => fs.readFileSync(path.join(fixtures, name));
const serverKey = load('server-key.pem');
const serverCert = load('server.pem');
const serverCA = load('ca.pem');
const clientKey = load('client-key.pem');
const clientCert = load('client.pem');
const clientCA = load('client-ca.pem');
const v1Key = load('rsa-v1-key.pem');
const v1Cert = load('rsa-v1-cert.pem');
async function one(version, scenario) {
  return new Promise((resolve, reject) => {
    const result = { version, scenario, server: null, client: null, clientSecure: false, serverSecure: false, serverAuthorized: null };
    let client;
    let finished = false;
    const server = tls.createServer({ key: serverKey, cert: serverCert, ca: scenario === 'empty-roots-crl' ? [] : (['untrusted', 'v1-untrusted', 'relaxed'].includes(scenario)) ? serverCA : scenario === 'v1-trusted' ? v1Cert : clientCA,
      crl: scenario === 'empty-roots-crl' ? load('crl/revoked-crl.pem') : undefined,
      requestCert: true, rejectUnauthorized: scenario !== 'relaxed', minVersion: version, maxVersion: version });
    const timer = setTimeout(() => {
      client?.destroy();
      server.close();
      reject(new Error(`TLS handshake timed out: ${version} ${scenario}`));
    }, 5000);
    function done() {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      client?.destroy();
      server.close(() => resolve(result));
    }
    server.on('error', reject);
    server.on('secureConnection', (socket) => { result.serverSecure = true; result.serverAuthorized = socket.authorized; done(); });
    server.on('tlsClientError', (error) => { result.server = error.code || error.message; setTimeout(done, 50); });
    server.listen(0, '127.0.0.1', () => {
      const credentials = scenario === 'missing' ? {} : scenario.startsWith('v1-') ? { key: v1Key, cert: v1Cert } : { key: clientKey, cert: clientCert };
      client = tls.connect({ host: '127.0.0.1', port: server.address().port, ca: scenario === 'server-untrusted' ? clientCA : serverCA, checkServerIdentity: () => undefined,
        minVersion: version, maxVersion: version, ...credentials });
      client.on('secureConnect', () => { result.clientSecure = true; });
      client.on('error', (error) => { result.client = error.code || error.message; });
    });
  });
}
(async () => {
  const result = [];
  for (const version of ['TLSv1.2', 'TLSv1.3'])
    for (const scenario of ['missing', 'untrusted', 'trusted', 'relaxed', 'server-untrusted', 'v1-untrusted', 'v1-trusted', 'empty-roots-crl']) result.push(await one(version, scenario));
  console.log(JSON.stringify(result));
})().catch((error) => { console.error(error); process.exitCode = 1; });
