'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.env.NODE_TLS_KEY_FIXTURES;
const read = (name) => fs.readFileSync(path.join(dir, name));
const root = read('ca1-cert.pem');
const intermediate = read('ca3-cert.pem');
const leaf = read('agent6-cert.pem');
const leafKey = read('agent6-key.pem');
const serverCert = read('agent1-cert.pem');
const serverKey = read('agent1-key.pem');
const directCert = fs.readFileSync(path.join(__dirname, 'direct-serverAuth.pem'));
const directKey = fs.readFileSync(path.join(__dirname, 'direct-key.pem'));

async function clientCheck(ca, allowPartialTrustChain, expected, direct = false) {
  const server = tls.createServer({ key: direct ? directKey : leafKey,
                                    cert: direct ? directCert : leaf }, (socket) => socket.end());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let socket;
  try {
    const accepted = await new Promise((resolve) => {
      socket = tls.connect({ host: '127.0.0.1', port: server.address().port, ca,
                             allowPartialTrustChain, checkServerIdentity() {} });
      socket.once('secureConnect', () => resolve(true));
      socket.once('error', () => resolve(false));
    });
    assert.equal(accepted, expected);
  } finally {
    socket?.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function serverCheck(ca, allowPartialTrustChain, expected) {
  let client;
  const server = tls.createServer({ key: serverKey, cert: serverCert, ca,
                                    allowPartialTrustChain, requestCert: true,
                                    rejectUnauthorized: true });
  server.addContext('localhost', tls.createSecureContext({ key: serverKey, cert: serverCert, ca, allowPartialTrustChain }));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const accepted = await new Promise((resolve) => {
      server.once('secureConnection', (socket) => { socket.destroy(); resolve(true); });
      server.once('tlsClientError', () => resolve(false));
      client = tls.connect({ host: '127.0.0.1', port: server.address().port,
                             cert: leaf, key: leafKey, servername: 'localhost', rejectUnauthorized: false });
      client.on('error', () => {});
    });
    assert.equal(accepted, expected);
  } finally {
    client?.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  await clientCheck(intermediate, false, false);
  await clientCheck(intermediate, true, true);
  await clientCheck([root, intermediate], false, true);
  await clientCheck(directCert, false, true, true);
  await serverCheck(intermediate, false, false);
  await serverCheck(intermediate, true, true);
  await serverCheck([root, intermediate], false, true);
  console.log('partial chain roles passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
