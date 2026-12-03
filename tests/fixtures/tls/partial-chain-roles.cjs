'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.env.NODE_TLS_KEY_FIXTURES;
const read = (name) => fs.readFileSync(path.join(dir, name));
const root = read('ca1-cert.pem');
const intermediate = read('ca3-cert.pem');
const leaf = Buffer.from(read('agent6-cert.pem').toString().match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)[0]);
const leafKey = read('agent6-key.pem');
const serverCert = read('agent1-cert.pem');
const serverKey = read('agent1-key.pem');
const directCert = fs.readFileSync(path.join(__dirname, 'direct-serverAuth.pem'));
const directKey = fs.readFileSync(path.join(__dirname, 'direct-key.pem'));

async function clientCheck(ca, allowPartialTrustChain, expected, direct = false, certOverride = null) {
  const server = tls.createServer({ key: direct || certOverride ? directKey : leafKey,
                                    cert: certOverride || (direct ? directCert : leaf) }, (socket) => socket.end());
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



async function serverSelectedContexts() {
  const partial = tls.createSecureContext({ key: serverKey, cert: serverCert,
                                            ca: intermediate, allowPartialTrustChain: true });
  const complete = tls.createSecureContext({ key: serverKey, cert: serverCert, ca: intermediate });
  const server = tls.createServer({ key: serverKey, cert: serverCert, ca: intermediate,
                                    requestCert: true, rejectUnauthorized: true,
                                    SNICallback(name, done) {
                                      done(null, name === 'partial.test' ? partial : complete);
                                    } });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  async function connect(servername) {
    let client;
    const accepted = await new Promise((resolve) => {
      const success = (socket) => { server.off('tlsClientError', failure); socket.destroy(); resolve(true); };
      const failure = () => { server.off('secureConnection', success); resolve(false); };
      server.once('secureConnection', success);
      server.once('tlsClientError', failure);
      client = tls.connect({ host: '127.0.0.1', port: server.address().port, servername,
                             cert: leaf, key: leafKey, rejectUnauthorized: false });
      client.on('error', () => {});
    });
    client.destroy();
    return accepted;
  }
  try {
    assert.equal(await connect('partial.test'), true);
    assert.equal(await connect('complete.test'), false);
    assert.equal(await connect('partial.test'), true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function serverMutation() {
  const server = tls.createServer({ key: serverKey, cert: serverCert, ca: intermediate,
                                    requestCert: true, rejectUnauthorized: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  async function connect() {
    let client;
    const accepted = await new Promise((resolve) => {
      const success = (socket) => { server.off('tlsClientError', failure); socket.destroy(); resolve(true); };
      const failure = () => { server.off('secureConnection', success); resolve(false); };
      server.once('secureConnection', success);
      server.once('tlsClientError', failure);
      client = tls.connect({ host: '127.0.0.1', port: server.address().port,
                             cert: leaf, key: leafKey, rejectUnauthorized: false });
      client.on('error', () => {});
    });
    client.destroy();
    return accepted;
  }
  try {
    assert.equal(await connect(), false);
    server._sharedCreds.context.setAllowPartialTrustChain();
    assert.equal(await connect(), true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  await clientCheck(leaf, false, false);
  await clientCheck(leaf, true, true);
  await clientCheck(intermediate, false, false);
  await clientCheck(intermediate, true, true);
  await clientCheck([root, intermediate], false, true);
  await clientCheck(directCert, false, true, true);
  const legacyRoot = fs.readFileSync(path.join(__dirname, 'partial-root-md5.pem'));
  const modernLeaf = fs.readFileSync(path.join(__dirname, 'partial-leaf-sha256.pem'));
  await clientCheck(legacyRoot, false, true, false, modernLeaf);
  const md4Root = fs.readFileSync(path.join(__dirname, 'partial-root-md4.pem'));
  await clientCheck(md4Root, false, true, false, modernLeaf);
  const wrongPurpose = fs.readFileSync(path.join(__dirname, 'partial-leaf-clientauth.pem'));
  await clientCheck(wrongPurpose, true, false, false, wrongPurpose);
  await serverCheck(leaf, false, false);
  await serverCheck(leaf, true, true);
  await serverCheck(intermediate, false, false);
  await serverCheck(intermediate, true, true);
  await serverCheck([root, intermediate], false, true);
  await serverMutation();
  await serverSelectedContexts();
  console.log('partial chain roles passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
