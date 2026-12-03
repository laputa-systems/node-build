'use strict';

const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
const cert = read('server.pem');
const key = read('server-key.pem');
const ca = read('ca.pem');

function snapshot() {
  const empty = new tls.TLSSocket(new net.Socket(), { isServer: true });
  assert.deepEqual(empty.getCertificate(), {});
  assert.equal(empty.getX509Certificate(), undefined);
  empty.destroy();

  const context = tls.createSecureContext({ cert, key });
  const socket = new tls.TLSSocket(new net.Socket(), { isServer: true, secureContext: context });
  const fingerprint = new X509Certificate(cert).fingerprint256;
  assert.equal(socket.getCertificate().fingerprint256, fingerprint);
  assert.equal(socket.getX509Certificate().fingerprint256, fingerprint);
  context.context.setCert(read('rogue-server.pem'));
  assert.equal(socket.getCertificate().fingerprint256, fingerprint);
  assert.equal(socket.getX509Certificate().fingerprint256, fingerprint);
  socket.destroy();
  socket.destroy();
}

async function connect(version) {
  const server = tls.createServer({ cert, key, minVersion: version, maxVersion: version }, (socket) => {
    assert.equal(socket.getSession(), undefined);
    assert.throws(() => socket.setSession(Buffer.from([0])), {
      code: 'ERR_CRYPTO_OPERATION_FAILED', message: 'TLS server session import is not supported',
    });
    socket.once('data', (data) => { assert.equal(data.toString(), 'request'); socket.end('response'); });
  });
  server.on('tlsClientError', (error) => { throw error; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await new Promise((resolve, reject) => {
      const socket = tls.connect({ host: '127.0.0.1', port: server.address().port,
        servername: 'localhost', ca, minVersion: version, maxVersion: version }, () => {
        assert.equal(socket.getProtocol(), version);
        assert.throws(() => socket.getSession(), { code: 'ERR_CRYPTO_OPERATION_FAILED' });
        socket.write('request');
      });
      socket.on('error', reject);
      let data = '';
      socket.on('data', (chunk) => { data += chunk; });
      socket.on('close', () => {
        try { assert.equal(data, 'response'); resolve(); } catch (error) { reject(error); }
      });
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  snapshot();
  for (const version of ['TLSv1.2', 'TLSv1.3']) await connect(version);
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
