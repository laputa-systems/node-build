'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const dir = process.argv[2];
const marker = process.argv[3];
const read = (name) => fs.readFileSync(path.join(dir, name));

async function check({ client, clientKey, roots, expected, version }) {
  const server = https.createServer({
    key: read('server-key.pem'), cert: read('server.pem'), ca: roots,
    requestCert: true, rejectUnauthorized: false, minVersion: version, maxVersion: version,
  }, (req, res) => res.end(JSON.stringify({ authorized: req.socket.authorized,
                                           error: req.socket.authorizationError })));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const verdict = await new Promise((resolve, reject) => {
      const req = https.get({ host: '127.0.0.1', port: server.address().port,
                              servername: 'localhost', ca: read('ca.pem'),
                              cert: client && read(client), key: clientKey && read(clientKey),
                              minVersion: version, maxVersion: version }, (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => resolve(JSON.parse(data)));
      });
      req.on('error', reject);
    });
    assert.deepEqual(verdict, expected);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function checkStrict(client, clientKey, authorized) {
  const server = https.createServer({
    key: read('server-key.pem'), cert: read('server.pem'), ca: read('client-ca.pem'),
    requestCert: true, rejectUnauthorized: true,
  }, (req, res) => res.end(String(req.socket.authorized)));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve) => {
      https.get({ host: '127.0.0.1', port: server.address().port,
                  servername: 'localhost', ca: read('ca.pem'),
                  cert: client && read(client), key: clientKey && read(clientKey) }, (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => resolve(data));
      }).on('error', () => resolve('rejected'));
    });
    assert.equal(result, authorized ? 'true' : 'rejected');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  await checkStrict('client.pem', 'client-key.pem', true);
  await checkStrict('rogue-client.pem', 'rogue-client-key.pem', false);
  await checkStrict(null, null, false);
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    await check({ client: 'client.pem', clientKey: 'client-key.pem', roots: read('client-ca.pem'),
                  expected: { authorized: true, error: null }, version });
    await check({ client: 'rogue-client.pem', clientKey: 'rogue-client-key.pem', roots: read('client-ca.pem'),
                  expected: { authorized: false, error: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }, version });
    await check({ client: 'rogue-server.pem', clientKey: 'rogue-server-key.pem', roots: read('client-ca.pem'),
                  expected: { authorized: false, error: process.env.NODE_RUSTLS_CONTRACT === '1'
                    ? 'INVALID_PURPOSE' : 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }, version });
    await check({ roots: read('client-ca.pem'),
                  expected: { authorized: false, error: 'UNABLE_TO_GET_ISSUER_CERT' }, version });
    await check({ client: 'client.pem', clientKey: 'client-key.pem', roots: [],
                  expected: { authorized: false, error: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }, version });
  }
  if (process.env.NODE_RUSTLS_CONTRACT === '1') {
    assert.match(fs.readFileSync(marker, 'utf8'), /rustls-server-handshake/);
    assert.match(fs.readFileSync(marker, 'utf8'), /rustls-client-handshake/);
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
