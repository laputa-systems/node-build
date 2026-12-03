'use strict';

const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
const initial = { key: read('server-key.pem'), cert: read('server.pem') };
const selected = { key: read('rogue-server-key.pem'), cert: read('rogue-server.pem') };
const ca = [read('ca.pem'), read('rogue-ca.pem')];
const primary = new X509Certificate(initial.cert).fingerprint256;
const alternate = new X509Certificate(selected.cert).fingerprint256;
const rsa = { key: read('../test-key.pem'), cert: read('../test-cert.pem') };
const rsaFingerprint = new X509Certificate(rsa.cert).fingerprint256;

function certificates(socket) {
  return [socket.getCertificate()?.fingerprint256 || null,
          socket.getX509Certificate()?.fingerprint256 || null];
}

async function check(version, hasInitial, action) {
  const result = { version, hasInitial, action };
  const context = tls.createSecureContext(selected);
  const server = tls.createServer({
    ...(hasInitial ? initial : {}), minVersion: version, maxVersion: version,
    SNICallback(_name, callback) { callback(null, context); },
    ALPNCallback(info) {
      result.before = certificates(this);
      if (action !== 'none') {
        try {
          const pending = action === 'pending' ? tls.createSecureContext(rsa) : null;
          if (pending) pending.context.setKey(initial.key);
          this.setKeyCert(pending || (action === 'valid' ? initial : action === 'cert' ? { cert: selected.cert } : {}));
          result.setError = null;
        } catch (error) {
          result.setError = { code: error.code || null, message: error.message };
        }
        result.after = certificates(this);
      }
      return info.protocols[0];
    },
  }, (socket) => {
    result.server = certificates(socket);
    socket.end('ok');
  });
  server.on('tlsClientError', (_error, socket) => { result.failureCert = certificates(socket); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await new Promise((resolve) => {
      const socket = tls.connect({ host: '127.0.0.1', port: server.address().port,
        servername: 'localhost', ca, minVersion: version, maxVersion: version, ALPNProtocols: ['h2'] }, () => {
        result.peer = socket.getPeerCertificate().fingerprint256;
        socket.end();
      });
      socket.resume();
      socket.on('error', () => { result.clientFailed = true; });
      socket.on('close', resolve);
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  const expectedBefore = version === 'TLSv1.2' ? alternate : hasInitial ? primary : null;
  assert.deepEqual(result.before, [expectedBefore, expectedBefore]);
  if (action !== 'none') {
    const after = action === 'valid' ? primary : action === 'cert' ? alternate :
      action === 'pending' ? rsaFingerprint : expectedBefore;
    assert.deepEqual(result.after, [after, after]);
    if (action === 'valid') assert.equal(result.setError, null);
    if (action === 'cert' || action === 'pending')
      assert.equal(result.setError.code, 'ERR_SSL_PASSED_A_NULL_PARAMETER');
    if (action === 'empty') assert.deepEqual(result.setError, { code: null, message: 'SetKeyCert' });
  }
  if (version === 'TLSv1.2' && action === 'cert') {
    assert.equal(result.clientFailed, true);
    assert.deepEqual(result.failureCert, [alternate, alternate]);
  } else {
    const negotiated = version === 'TLSv1.2' && action === 'valid' ? primary : alternate;
    assert.deepEqual(result.server, [negotiated, negotiated]);
    assert.equal(result.peer, negotiated);
  }
  return result;
}

async function main() {
  const results = [];
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    for (const hasInitial of [true, false]) {
      for (const action of ['none', 'valid', 'cert', 'empty']) {
        results.push(await check(version, hasInitial, action));
      }
    }
  }
  if (process.env.NODE_TEST_PENDING_KEY === '1') await check('TLSv1.3', false, 'pending');
  process.stdout.write(JSON.stringify(results));
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
