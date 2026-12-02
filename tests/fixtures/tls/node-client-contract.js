'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const tls = require('node:tls');

const dir = process.argv[2];
const marker = process.argv[3];
const read = (name) => fs.readFileSync(path.join(dir, name));
const ca = read('ca.pem');
const rogue = read('rogue-ca.pem');
const payload = 'node rustls '.repeat(25000);
let plaintextBytes = 0;
const serverNames = [];
const server = https.createServer({ key: read('server-key.pem'), cert: read('server.pem'), ALPNProtocols: ['http/1.1'] },
                                  (req, res) => {
                                    let body = '';
                                    req.setEncoding('utf8');
                                    req.on('data', (chunk) => { body += chunk; });
                                    req.on('end', () => res.end(body || payload));
                                  });
server.on('secureConnection', (socket) => {
  if (process.env.NODE_RUSTLS_SERVER_CONTRACT === '1') checkRetiredSocketMethods(socket);
  serverNames.push(socket.servername || '');
  socket.on('data', (chunk) => { plaintextBytes += chunk.length; });
});

function checkRetiredSocketMethods(socket) {
  let returned = false;
  let calls = 0;
  assert.equal(socket.renegotiate({ requestCert: true }, (error) => {
    assert.equal(returned, true);
    assert.equal(error.code, 'ERR_TLS_RENEGOTIATION_UNSUPPORTED');
    calls++;
  }), false);
  returned = true;
  socket.once('close', () => assert.equal(calls, 1));
  assert.throws(() => socket.enableTrace(), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  for (const method of ['getFinished', 'getPeerFinished']) {
    assert.throws(() => socket[method](), { code: 'ERR_CRYPTO_OPERATION_FAILED' });
  }
}

function request(port, options) {
  return new Promise((resolve) => {
    let connection;
    const { requestBody, ...tlsOptions } = options;
    const req = https.request({ host: '127.0.0.1', port, agent: false, ...tlsOptions }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve({ body, connection }));
    });
    req.on('socket', (socket) => {
      socket.once('secureConnect', () => {
        if (process.env.NODE_RUSTLS_CONTRACT === '1') {
          checkRetiredSocketMethods(socket);
          assert.equal(socket.exportKeyingMaterial(16, 'test').length, 16);
        }
        connection = {
          x509: socket.getPeerX509Certificate(),
          authorized: socket.authorized,
          authorizationError: socket.authorizationError,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher(),
          alpn: socket.alpnProtocol,
          peer: socket.getPeerCertificate(),
        };
      });
    });
    req.on('error', (error) => resolve({ error }));
    req.end(requestBody);
  });
}

async function run() {
  if (process.env.NODE_RUSTLS_SERVER_CONTRACT === '1') {
    for (const create of [tls.createServer, tls.connect, (options) => new tls.TLSSocket(null, options)]) {
      for (const options of [{ enableTrace: true }, { pskCallback() {} }, { pskIdentityHint: 'client' }]) {
        assert.throws(() => create({ port: 1, ...options }), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
      }
      for (const options of [{ enableTrace: 'true' }, { pskCallback: 1 }, { pskIdentityHint: 1 }]) {
        assert.throws(() => create({ port: 1, ...options }), { code: 'ERR_INVALID_ARG_TYPE' });
      }
    }
  }
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  try {
    if (process.env.NODE_RUSTLS_AUX_EXPECT_ERROR === '1') {
      const restricted = await request(port, { servername: 'localhost' });
      assert.match(restricted.error.message, /auxiliary trust restrictions are not supported/);
      return;
    }
    if (process.env.NODE_RUSTLS_CA_EXPECT_MISSING === '1') {
      const missing = await request(port, { servername: 'localhost' });
      assert.ok(missing.error);
      return;
    }
    let result = await request(port, { ca, servername: 'localhost' });
    assert.equal(result.body, payload);
    assert.equal(result.connection.authorized, true);
    assert.equal(result.connection.protocol, 'TLSv1.3');
    assert.match(result.connection.peer.subjectaltname, /DNS:localhost/);
    assert.match(result.connection.x509.subjectAltName, /DNS:localhost/);

    result = await request(port, { ca, servername: 'localhost', maxVersion: 'TLSv1.2' });
    assert.equal(result.body, payload);
    assert.equal(result.connection.protocol, 'TLSv1.2');

    result = await request(port, {
      ca, servername: 'localhost', minVersion: 'TLSv1.3',
      ciphers: 'TLS_AES_256_GCM_SHA384',
    });
    assert.equal(result.body, payload);
    assert.equal(result.connection.cipher.standardName, 'TLS_AES_256_GCM_SHA384');

    result = await request(port, { servername: 'localhost' });
    assert.equal(result.body, payload);
    assert.equal(result.connection.authorized, true);

    result = await request(port, { ca, servername: 'localhost', ALPNProtocols: ['http/1.1'] });
    assert.equal(result.body, payload);
    assert.equal(result.connection.alpn, 'http/1.1');

    const upload = 'client upload '.repeat(100000);
    result = await request(port, { ca, servername: 'localhost', method: 'POST', requestBody: upload });
    assert.equal(result.body, upload);

    const beforeNoSni = serverNames.length;
    result = await request(port, { ca, servername: '', rejectUnauthorized: false });
    assert.equal(result.body, payload);
    assert.equal(result.connection.authorized, true);
    assert.equal(serverNames[beforeNoSni], '');

    let calls = 0;
    result = await request(port, {
      ca, servername: 'wrong.test',
      checkServerIdentity(name, cert) {
        calls++;
        assert.equal(name, 'wrong.test');
        assert.match(cert.subjectaltname, /DNS:localhost/);
        return undefined;
      },
    });
    assert.equal(result.body, payload);
    assert.equal(calls, 1);
    assert.equal(result.connection.authorized, true);

    result = await request(port, { ca, servername: 'wrong.test' });
    assert.equal(result.error.code, 'ERR_TLS_CERT_ALTNAME_INVALID');

    const beforeRejectedRequest = plaintextBytes;
    result = await request(port, { ca: rogue, servername: 'localhost' });
    assert.ok(result.error);
    assert.equal(result.error.code, 'SELF_SIGNED_CERT_IN_CHAIN');
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(plaintextBytes, beforeRejectedRequest);
    await new Promise((resolve, reject) => {
      const socket = tls.connect({ host: '127.0.0.1', port, ca: rogue, servername: 'localhost' });
      socket.on('error', resolve);
      socket.on('secureConnect', () => reject(new Error('untrusted TLS connection was accepted')));
      socket.write('secret-before-authorization');
    });
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(plaintextBytes, beforeRejectedRequest);

    for (const roots of [rogue, []]) {
      result = await request(port, { ca: roots, servername: 'localhost', rejectUnauthorized: false });
      assert.equal(result.body, payload);
      assert.equal(result.connection.authorized, false);
      assert.equal(result.connection.authorizationError, 'SELF_SIGNED_CERT_IN_CHAIN');
    }

    result = await request(port, {
      ca, servername: 'wrong.test', rejectUnauthorized: false,
      checkServerIdentity: tls.checkServerIdentity,
    });
    assert.equal(result.body, payload);
    assert.equal(result.connection.authorized, false);
    assert.equal(result.connection.authorizationError, 'ERR_TLS_CERT_ALTNAME_INVALID');

    const priorContext = tls.createSecureContext();
    tls.setDefaultCACertificates([rogue]);
    result = await request(port, { servername: 'localhost' });
    assert.equal(result.error.code, 'SELF_SIGNED_CERT_IN_CHAIN');
    result = await request(port, { ca, servername: 'localhost' });
    assert.equal(result.body, payload);
    result = await request(port, { secureContext: priorContext, servername: 'localhost' });
    assert.equal(result.body, payload);
    tls.setDefaultCACertificates([]);
    result = await request(port, { servername: 'localhost', rejectUnauthorized: false });
    assert.equal(result.body, payload);
    assert.equal(result.connection.authorized, false);
    assert.equal(result.connection.authorizationError, 'SELF_SIGNED_CERT_IN_CHAIN');

    if (process.env.NODE_RUSTLS_CONTRACT === '1') {
      result = await request(port, {
        ca, servername: 'localhost', cert: read('server.pem'), key: read('server-key.pem'),
      });
      assert.equal(result.body, payload);
    }
    const marks = fs.readFileSync(marker, 'utf8').split('\n');
    assert.ok(marks.filter((line) => line === 'rustls-client-handshake').length >= 19);
    if (process.env.NODE_RUSTLS_SERVER_CONTRACT === '1')
      assert.ok(marks.filter((line) => line === 'rustls-server-handshake').length >= 10);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
