'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { SSL_OP_NO_TLSv1_2 } = require('node:crypto').constants;
const fixtures = process.argv[2];
const read = (name) => fs.readFileSync(path.join(fixtures, name));
const cert = read('server.pem');
const key = read('server-key.pem');
const ca = read('ca.pem');
const aes128 = 'ECDHE-ECDSA-AES128-GCM-SHA256';
const aes256 = 'ECDHE-ECDSA-AES256-GCM-SHA384';

async function connect(serverOptions, clientOptions) {
  const server = tls.createServer({ cert, key, ...serverOptions }, (socket) => socket.end());
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    return await new Promise((resolve) => {
      const socket = tls.connect({ port: server.address().port, host: '127.0.0.1',
                                   servername: 'localhost', ca, ...clientOptions });
      socket.once('secureConnect', () => {
        const cipher = socket.getCipher();
        const version = socket.getProtocol();
        socket.destroy();
        resolve({ version, cipher });
      });
      socket.once('error', () => resolve('rejected'));
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  const v12 = { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' };
  const v13 = { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' };
  const selected = tls.createSecureContext({ cert, key, ...v12, ciphers: aes128 });
  if (process.env.NODE_RUSTLS_OWNED_CIPHERS === '1')
    assert.throws(() => tls.createSecureContext({ ciphers: 'HIGH:@STRENGTH' }),
                  { code: 'ERR_CRYPTO_OPERATION_FAILED' });
  const cases = [
    [{ ...v12, ciphers: `${aes256}:${aes128}`, honorCipherOrder: true },
     { ...v12, ciphers: `${aes128}:${aes256}` }],
    [{ ...v12, ciphers: `${aes256}:${aes128}`, honorCipherOrder: false },
     { ...v12, ciphers: `${aes128}:${aes256}` }],
    [{ ...v12, ciphers: 'HIGH:!AES128' }, { ...v12, ciphers: aes128 }],
    [{ ...v12, ciphers: 'HIGH:-AES128:AES128' }, { ...v12, ciphers: aes128 }],
    [{ ...v13, ciphers: 'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256', honorCipherOrder: true },
     { ...v13, ciphers: 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384' }],
    [{ ...v13, ciphers: 'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256', honorCipherOrder: false },
     { ...v13, ciphers: 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384' }],
    [{ ...v13, ciphers: 'TLS_AES_128_GCM_SHA256' },
     { ...v13, ciphers: 'TLS_AES_128_GCM_SHA256' }],
    [{ secureOptions: SSL_OP_NO_TLSv1_2 }, { ...v12, ciphers: aes128 }],
    [{ ...v12, SNICallback(_name, callback) { callback(null, selected); } },
     { ...v12, ciphers: aes256 }],
  ];
  const socket = new tls.TLSSocket();
  assert.equal(socket.getCipher(), undefined);
  socket.destroy();
  const results = [];
  for (const [server, client] of cases) results.push(await connect(server, client));
  process.stdout.write(`${JSON.stringify(results)}\n`);
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
