'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
const cert = read('server.pem');
const key = read('server-key.pem');
const ca = read('ca.pem');

async function test(version, cipher) {
  const options = { minVersion: version, maxVersion: version, ciphers: cipher };
  const context = tls.createSecureContext({ ...options, ca });
  const expected = version === 'TLSv1.2' ? 0x0303 : 0x0304;
  assert.equal(context.context.getMinProto(), expected);
  assert.equal(context.context.getMaxProto(), expected);
  context.context.setMinProto(expected);
  context.context.setMaxProto(expected);
  context.context.setSigalgs('ECDSA+SHA256');
  assert.throws(() => context.context.setSigalgs('ECDSA+SHA512:bad'),
                (error) => error.code === undefined);
  assert.throws(() => context.context.setSigalgs('ECDSA+SHA512'),
                { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  assert.equal(context.context.getMinProto(), expected);
  assert.equal(context.context.getMaxProto(), expected);
  if (version === 'TLSv1.2') {
    assert.throws(() => context.context.setCiphers('HIGH:!HIGH'),
                  { message: 'error:0A0000B9:SSL routines::no cipher match',
                    library: 'SSL routines', reason: 'no cipher match', code: 'ERR_SSL_NO_CIPHER_MATCH' });
  } else {
    assert.throws(() => context.context.setCipherSuites('not-a-cipher'),
                  { code: 'ERR_CRYPTO_OPERATION_FAILED' });
  }
  const server = tls.createServer({ ...options, cert, key }, (socket) => socket.end());
  server.on('tlsClientError', (error) => { throw error; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await new Promise((resolve, reject) => {
      const socket = tls.connect({ host: '127.0.0.1', port: server.address().port,
                                   servername: 'localhost', secureContext: context });
      socket.on('error', reject);
      socket.on('secureConnect', () => {
        try {
          assert.equal(socket.getProtocol(), version);
          assert.equal(socket.getCipher().name, cipher);
          socket.end();
          resolve();
        } catch (error) { reject(error); }
      });
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  await test('TLSv1.2', 'ECDHE-ECDSA-AES128-GCM-SHA256');
  await test('TLSv1.3', 'TLS_AES_128_GCM_SHA256');
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
