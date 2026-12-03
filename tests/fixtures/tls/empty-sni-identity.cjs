'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const read = (name) => fs.readFileSync(path.join(__dirname, name));

async function absentIdentity(version, sni, incompatible = false, alpn = false) {
  const options = { minVersion: version, maxVersion: version };
  if (incompatible) { options.key = read('server-key.pem'); options.cert = read('server.pem'); }
  if (alpn) options.ALPNCallback = () => 'h2';
  if (sni) options.SNICallback = (_, done) => done(null, tls.createSecureContext());
  let client;
  const server = tls.createServer(options);
  try {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const serverError = new Promise((resolve) => server.once('tlsClientError', resolve));
    const clientError = new Promise((resolve) => {
      client = tls.connect({ host: '127.0.0.1', port: server.address().port,
                             servername: sni ? 'localhost' : undefined,
                             minVersion: version, maxVersion: version, rejectUnauthorized: false,
                             sigalgs: incompatible ? 'RSA-PSS+SHA256' : undefined,
                             ALPNProtocols: alpn ? ['h2'] : undefined });
      client.once('error', resolve);
      client.once('secureConnect', () => { throw new Error('unexpected secure connection'); });
    });
    const [serverResult, clientResult] = await Promise.all([serverError, clientError]);
    assert.equal(serverResult.code, version === 'TLSv1.2' ? 'ERR_SSL_NO_SHARED_CIPHER' : 'ERR_SSL_NO_SUITABLE_SIGNATURE_ALGORITHM');
    assert.equal(clientResult.code, 'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE');
  } finally {
    client?.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function incompleteIdentity(product) {
  let client;
  const server = tls.createServer({ cert: read('server.pem'),
                                    SNICallback: (_, done) => done(null, tls.createSecureContext()) });
  try {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const serverError = new Promise((resolve) => server.once('tlsClientError', resolve));
    const clientError = new Promise((resolve) => {
      client = tls.connect({ host: '127.0.0.1', port: server.address().port,
                             servername: 'localhost', rejectUnauthorized: false });
      client.once('error', resolve);
      client.once('secureConnect', () => { throw new Error('unexpected secure connection'); });
    });
    const [serverResult, clientResult] = await Promise.all([serverError, clientError]);
    if (product) {
      assert.match(serverResult.message, /Cannot encode TLS server identity/);
      assert.equal(clientResult.code, 'ECONNRESET');
    } else {
      assert.equal(serverResult.code, 'ERR_SSL_NO_SUITABLE_SIGNATURE_ALGORITHM');
      assert.equal(clientResult.code, 'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE');
    }
  } finally {
    client?.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function defaultIdentity(version, sni) {
  const options = { key: read('server-key.pem'), cert: read('server.pem'),
                    minVersion: version, maxVersion: version };
  if (sni) options.SNICallback = (_, done) => done(null, tls.createSecureContext());
  let client;
  const server = tls.createServer(options, (socket) => socket.end());
  try {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    await new Promise((resolve, reject) => {
      client = tls.connect({ host: '127.0.0.1', port: server.address().port,
                             servername: sni ? 'localhost' : undefined,
                             minVersion: version, maxVersion: version, ca: read('ca.pem'),
                             checkServerIdentity() {} });
      client.once('secureConnect', resolve);
      client.once('error', reject);
    });
    assert.equal(client.authorized, true);
  } finally {
    client?.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  for (const version of ['TLSv1.2', 'TLSv1.3'])
    for (const sni of [false, true]) {
      await absentIdentity(version, sni);
      await absentIdentity(version, sni, true);
      await absentIdentity(version, sni, false, true);
      await defaultIdentity(version, sni);
    }
  await incompleteIdentity(process.argv[2] === 'product');
  console.log('empty SNI identity controls passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
