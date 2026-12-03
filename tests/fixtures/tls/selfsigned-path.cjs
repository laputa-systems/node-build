'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const keys = process.argv[2];
const load = (name) => fs.readFileSync(path.join(keys, `${name}.pem`));
const key = load('agent10-key');
const chain = load('agent10-cert');
const leaf = Buffer.from(chain.toString().split(/(?<=-----END CERTIFICATE-----)\s*(?=-----BEGIN CERTIFICATE-----)/)[0] + '\n');
const root = load('ca2-cert');
const badRoot = new (require('node:crypto').X509Certificate)(root).raw;
badRoot[badRoot.length - 1] ^= 1;
const badRootPem = Buffer.from(`-----BEGIN CERTIFICATE-----\n${badRoot.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`);
const unrelated = load('ca1-cert');
const loadCrlFixture = (name) => fs.readFileSync(path.join(__dirname, 'crl', name));
const crl = loadCrlFixture('revoked-crl.pem');
async function one(version, scenario, strict) {
  return new Promise((resolve, reject) => {
    let client;
    let finished = false;
    const cert = scenario === 'revoked' ? loadCrlFixture('revoked.pem') : Buffer.concat([scenario === 'missing-v1-root' ? leaf : chain, scenario === 'unrelated' ? unrelated : scenario === 'missing' ? Buffer.alloc(0) : scenario === 'bad-root-signature' ? badRootPem : root]);
    const server = tls.createServer({ key: scenario === 'revoked' ? loadCrlFixture('revoked-key.pem') : key, cert, minVersion: version, maxVersion: version });
    const timeout = setTimeout(() => { client?.destroy(); server.close(); reject(new Error(`timeout: ${version} ${scenario}`)); }, 5000);
    function done(result) {
      if (finished) return;
      finished = true;
      clearTimeout(timeout);
      client?.destroy();
      server.close(() => resolve({ version, scenario, strict, ...result }));
    }
    server.on('error', reject);
    server.on('tlsClientError', () => {});
    server.listen(0, '127.0.0.1', () => {
      client = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: scenario === 'revoked' ? 'localhost' : 'agent10.example.com',
        ...(scenario === 'trusted' ? { ca: root } : scenario === 'revoked' ? { ca: loadCrlFixture('ca.pem') } : {}), ...(['selfsigned-crl', 'revoked'].includes(scenario) ? { crl } : {}), rejectUnauthorized: strict,
        minVersion: version, maxVersion: version });
      client.on('secureConnect', () => done({ authorized: client.authorized, error: client.authorizationError || null }));
      client.on('error', (error) => done({ authorized: false, error: error.code || error.message }));
    });
  });
}
(async () => {
  const results = [];
  for (const version of ['TLSv1.2', 'TLSv1.3'])
    for (const scenario of ['selfsigned', 'selfsigned-crl', 'missing', 'missing-v1-root', 'bad-root-signature', 'unrelated', 'trusted', 'revoked'])
      for (const strict of [true, false]) results.push(await one(version, scenario, strict));
  console.log(JSON.stringify(results));
})().catch((error) => { console.error(error); process.exitCode = 1; });
