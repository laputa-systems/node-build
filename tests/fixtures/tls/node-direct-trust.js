'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const dir = process.argv[2];
const marker = process.argv[3];
const rustls = process.env.NODE_RUSTLS_CONTRACT === '1';
const key = fs.readFileSync(path.join(dir, 'direct-key.pem'));

async function check(name, hostname, expected) {
  const cert = fs.readFileSync(path.join(dir, name));
  const server = tls.createServer({ key, cert }, (socket) => socket.end());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve) => {
      const socket = tls.connect({ host: '127.0.0.1', port: server.address().port,
                                   servername: hostname, ca: cert });
      socket.on('secureConnect', () => { socket.end(); resolve('accepted'); });
      socket.on('error', (error) => resolve(error.code));
    });
    assert.equal(result, expected, `${name} ${hostname}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  await check('direct-serverAuth.pem', 'localhost', 'accepted');
  await check('direct-serverAuth.pem', 'wrong.test', 'ERR_TLS_CERT_ALTNAME_INVALID');
  await check('direct-clientAuth.pem', 'localhost', 'INVALID_PURPOSE');
  await check('direct-keyCertSign.pem', 'localhost', 'INVALID_PURPOSE');
  await check('direct-expired.pem', 'localhost', 'CERT_HAS_EXPIRED');
  await check('direct-nonself.pem', 'localhost', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE');
  await check('direct-badsig.pem', 'localhost', rustls ? 'CERT_SIGNATURE_FAILURE' : 'accepted');
  if (rustls) assert.match(fs.readFileSync(marker, 'utf8'), /rustls-client-handshake/);
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
