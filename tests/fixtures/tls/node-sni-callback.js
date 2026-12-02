'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const marker = process.argv[3];
const read = (name) => fs.readFileSync(path.join(dir, name));
const primaryFingerprint = new crypto.X509Certificate(read('server.pem')).fingerprint256;
const alternateFingerprint = new crypto.X509Certificate(read('rogue-server.pem')).fingerprint256;

async function check(mode, version) {
  const events = [];
  const alternate = tls.createSecureContext({ key: read('rogue-server-key.pem'), cert: read('rogue-server.pem') });
  const trustOnly = tls.createSecureContext({ ca: read('client-ca.pem') });
  const options = {
    key: read('server-key.pem'), cert: read('server.pem'), minVersion: version, maxVersion: version,
    ALPNCallback(info) {
      events.push('alpn');
      if (mode === 'replace-trust') {
        this.setKeyCert({ key: read('server-key.pem'), cert: read('server.pem'), ca: read('client-ca.pem') });
      } else if (mode === 'replace') {
        this.setKeyCert({ key: read('server-key.pem'), cert: read('server.pem') });
        assert.equal(this.getX509Certificate().fingerprint256, primaryFingerprint);
      }
      return info.protocols[0];
    },
    SNICallback(name, callback) {
      events.push('sni');
      assert.equal(name, 'localhost');
      setImmediate(() => {
        if (mode === 'error') return callback(new Error('sni failed'));
        if (mode === 'invalid') return callback(null, {});
        if (mode === 'fallback') return callback(null, null);
        if (mode === 'trust') return callback(null, trustOnly);
        callback(null, alternate);
        if (mode === 'double') callback(null, alternate);
      });
    },
  };
  if (mode === 'sni-only') delete options.ALPNCallback;
  if (mode === 'replace-trust') delete options.SNICallback;
  const clientAuth = mode === 'trust' || mode === 'replace-trust';
  if (clientAuth) {
    options.requestCert = true;
    options.rejectUnauthorized = true;
    options.ca = read('rogue-ca.pem');
  }
  const server = https.createServer(options, (req, res) => {
    const socket = req.socket;
    const local = socket.getCertificate().fingerprint256;
    assert.equal(socket.getX509Certificate().fingerprint256, local);
    socket.setKeyCert(alternate);
    assert.equal(socket.getCertificate().fingerprint256, alternateFingerprint);
    res.end(JSON.stringify({ authorized: socket.authorized, local }));
  });
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve) => {
      let fingerprint;
      const request = https.get({ host: '127.0.0.1', port: server.address().port,
                                  servername: mode === 'no-sni' ? '' : 'localhost',
                                  ca: [read('ca.pem'), read('rogue-ca.pem')],
                                  cert: clientAuth ? read('client.pem') : undefined,
                                  key: clientAuth ? read('client-key.pem') : undefined,
                                  ALPNProtocols: mode === 'sni-only' ? undefined : ['http/1.1'],
                                  minVersion: version, maxVersion: version,
                                  agent: false }, (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => resolve({ fingerprint, body: JSON.parse(data) }));
      });
      request.on('socket', (socket) => socket.on('secureConnect', () => {
        fingerprint = socket.getPeerCertificate().fingerprint256;
      }));
      request.on('error', (error) => resolve({ error }));
    });
    if (mode === 'error' || mode === 'invalid' || mode === 'double') {
      assert.ok(result.error, mode);
      if (mode !== 'double')
        assert.deepEqual(events, version === 'TLSv1.2' ? ['sni'] : ['alpn', 'sni']);
    } else {
      const selected = ['alternate', 'sni-only'].includes(mode) || (mode === 'replace' && version === 'TLSv1.3');
      assert.equal(result.fingerprint, selected ? alternateFingerprint : primaryFingerprint);
      assert.equal(result.body.local, result.fingerprint);
      assert.deepEqual(events, ['no-sni', 'replace-trust'].includes(mode) ? ['alpn'] : mode === 'sni-only' ? ['sni'] :
                       version === 'TLSv1.2' ? ['sni', 'alpn'] : ['alpn', 'sni']);
      if (clientAuth) assert.equal(result.body.authorized, true);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function checkAddedContext(version) {
  const server = https.createServer({ key: read('server-key.pem'), cert: read('server.pem'),
                                      minVersion: version, maxVersion: version },
                                   (req, res) => res.end('added'));
  server.addContext('localhost', { key: read('rogue-server-key.pem'), cert: read('rogue-server.pem') });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve, reject) => {
      let fingerprint;
      const request = https.get({ host: '127.0.0.1', port: server.address().port,
                                  servername: 'localhost', ca: read('rogue-ca.pem'),
                                  minVersion: version, maxVersion: version }, (res) => {
        res.resume();
        res.on('end', () => resolve(fingerprint));
      });
      request.on('socket', (socket) => socket.on('secureConnect', () => {
        fingerprint = socket.getPeerCertificate().fingerprint256;
      }));
      request.on('error', reject);
    });
    assert.equal(result, alternateFingerprint);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    for (const mode of ['alternate', 'sni-only', 'replace', 'replace-trust', 'fallback', 'no-sni', 'trust', 'error', 'invalid', 'double']) await check(mode, version);
    await checkAddedContext(version);
  }
  if (process.env.NODE_RUSTLS_CONTRACT === '1') {
    const marks = fs.readFileSync(marker, 'utf8');
    assert.match(marks, /rustls-client-handshake/);
    assert.match(marks, /rustls-server-handshake/);
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
