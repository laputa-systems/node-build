'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const source = process.argv[2];
const fixtures = process.argv[3];
const load = (name) => fs.readFileSync(path.join(source, `${name}.pem`));
const local = (name) => fs.readFileSync(path.join(fixtures, name));
const root = load('ca2-cert');
const key = load('agent10-key');
const cert = Buffer.concat([load('agent10-cert'), root]);
async function one(version, trusted, strict) {
  return new Promise((resolve, reject) => {
    let client;
    let finished = false;
    const server = tls.createServer({ key: local('server-key.pem'), cert: local('server.pem'),
      ca: trusted ? root : local('client-ca.pem'), requestCert: true, rejectUnauthorized: strict,
      minVersion: version, maxVersion: version });
    const timeout = setTimeout(() => { client?.destroy(); server.close(); reject(new Error('TLS handshake timed out')); }, 5000);
    function done(authorized, error) {
      if (finished) return;
      finished = true;
      clearTimeout(timeout);
      client?.destroy();
      server.close(() => resolve({ version, trusted, strict, authorized, error }));
    }
    server.on('error', reject);
    server.on('secureConnection', (socket) => done(socket.authorized, socket.authorizationError || null));
    server.on('tlsClientError', (error) => done(false, error.code || error.message));
    server.listen(0, '127.0.0.1', () => {
      client = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: 'localhost',
        ca: local('ca.pem'), key, cert, minVersion: version, maxVersion: version });
      client.on('error', () => {});
    });
  });
}
(async () => {
  const results = [];
  for (const version of ['TLSv1.2', 'TLSv1.3'])
    for (const trusted of [true, false])
      for (const strict of [true, false]) results.push(await one(version, trusted, strict));
  console.log(JSON.stringify(results));
})().catch((error) => { console.error(error); process.exitCode = 1; });
