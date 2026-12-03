'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { once } = require('node:events');

const root = process.argv[2];
const read = (name) => fs.readFileSync(path.join(root, name));
const pairs = {
  rsa: { key: read('test-key.pem'), cert: read('test-cert.pem') },
  ec: { key: read('tls/server-key.pem'), cert: read('tls/server.pem') },
  ec_alt: { key: read('tls/rogue-server-key.pem'), cert: read('tls/rogue-server.pem') },
};

async function client(port, version, cipher, sni, resume, clientAuth) {
  let session;
  const results = [];
  for (let i = 0; i < (resume ? 2 : 1); i++) {
    const socket = tls.connect({ host: '127.0.0.1', port, minVersion: version, maxVersion: version,
                                 ciphers: cipher || undefined, servername: sni ? 'localhost' : '',
                                 ALPNProtocols: ['test'], ca: [read('test-cert.pem'), read('tls/ca.pem'), read('tls/rogue-ca.pem')], session,
                                 key: clientAuth ? read('tls/client-key.pem') : undefined,
                                 cert: clientAuth ? read('tls/client.pem') : undefined });
    try {
      await once(socket, 'secureConnect');
    } catch {
      results.push({ ok: false });
      socket.destroy();
      continue;
    }
    results.push({ ok: true, reused: socket.isSessionReused(), cipher: socket.getCipher().name,
                   fingerprint: socket.getPeerCertificate().fingerprint256 });
    session = socket.getSession();
    socket.resume();
    await once(socket, 'close');
  }
  process.stdout.write(JSON.stringify(results));
}

async function runClient(reference, port, version, cipher, sni, resume, clientAuth) {
  const child = spawn(reference, [__filename, root, 'client', String(port), version, cipher,
                                  sni ? '1' : '0', resume ? '1' : '0', clientAuth ? '1' : '0']);
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8').on('data', (data) => { stdout += data; });
  child.stderr.setEncoding('utf8').on('data', (data) => { stderr += data; });
  const [code] = await once(child, 'close');
  assert.equal(code, 0, stderr);
  return JSON.parse(stdout);
}

async function check(reference, initial, replacement, version, options = {}) {
  let calls = 0;
  const events = [];
  const identity = Array.isArray(initial) ? {
    key: initial.map((name) => pairs[name].key), cert: initial.map((name) => pairs[name].cert),
  } : pairs[initial];
  const serverOptions = {
    ...identity, minVersion: version, maxVersion: version,
    ciphers: options.cipher || undefined, honorCipherOrder: options.serverOrder || false,
    ALPNCallback(info) {
      events.push('alpn');
      assert.equal(info.servername, options.sni ? 'localhost' : false);
      calls++;
      if (options.fragment) assert.equal(this.setMaxSendFragment(calls === 1 ? 512 : 16384), true);
      if (options.destroy) {
        this.destroy();
        return info.protocols[0];
      }
      if (replacement && (!options.resume || calls > 1)) {
        this.setKeyCert({ ...pairs[replacement], ca: options.clientAuth ? read('tls/rogue-ca.pem') : undefined });
      }
      return info.protocols[0];
    },
  };
  if (options.clientAuth) Object.assign(serverOptions, {
    requestCert: true, rejectUnauthorized: true, ca: read('tls/client-ca.pem'),
  });
  if (options.sni) serverOptions.SNICallback = (_name, callback) => {
    events.push('sni');
    callback(null, tls.createSecureContext(options.sniIdentity ? pairs[options.sniIdentity] : identity));
  };
  const authorizations = [];
  const server = tls.createServer(serverOptions, (socket) => {
    authorizations.push(socket.authorized);
    socket.end();
  });
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const results = await runClient(reference, server.address().port, version, options.clientCipher || options.cipher || '',
                                    !!options.sni, !!options.resume, !!options.clientAuth);
    assert.deepEqual(results.map((result) => result.ok), options.expected,
                     JSON.stringify({ initial, replacement, version, options, results, events }));
    if (options.expectedCipher) assert.equal(results[0].cipher, options.expectedCipher);
    if (options.expectedIdentity) {
      assert.equal(results[0].fingerprint, new X509Certificate(pairs[options.expectedIdentity].cert).fingerprint256);
    }
    if (options.resume) assert.deepEqual(results.map((result) => result.reused), [false, true]);
    if (options.clientAuth) assert.deepEqual(authorizations, [true, true]);
    assert.equal(calls, options.calls === undefined ? options.expected.length : options.calls);
    if (options.sni && options.expected[0]) {
      assert.deepEqual(events.slice(0, 2), version === 'TLSv1.2' ? ['sni', 'alpn'] : ['alpn', 'sni']);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  if (process.argv[3] === 'client') {
    await client(Number(process.argv[4]), process.argv[5], process.argv[6],
                 process.argv[7] === '1', process.argv[8] === '1', process.argv[9] === '1');
    return;
  }
  const reference = process.argv[3];
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    for (const initial of ['rsa', 'ec']) {
      for (const replacement of ['rsa', 'ec']) {
        for (const sni of [false, true]) {
          await check(reference, initial, replacement, version,
                      { sni, expected: [version === 'TLSv1.3' || initial === replacement] });
        }
      }
    }
  }
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    await check(reference, 'ec', 'ec_alt', version, { expected: [true], expectedIdentity: 'ec_alt' });
  }
  await check(reference, 'rsa', 'rsa', 'TLSv1.2', { sni: true, sniIdentity: 'ec', expected: [false] });
  await check(reference, 'rsa', 'ec', 'TLSv1.2', { sni: true, sniIdentity: 'ec', expected: [true], expectedIdentity: 'ec' });
  await check(reference, 'rsa', 'rsa', 'TLSv1.3', { sni: true, sniIdentity: 'ec', expected: [true], expectedIdentity: 'ec' });
  for (const initial of ['rsa', 'ec']) {
    for (const replacement of ['rsa', 'ec']) {
      await check(reference, initial, replacement, 'TLSv1.2', { resume: true, expected: [true, true] });
    }
  }
  for (const initial of [['rsa', 'ec'], ['ec', 'rsa']]) {
    for (const replacement of ['rsa', 'ec']) {
      for (const family of ['rsa', 'ec']) {
        const cipher = family === 'rsa' ? 'ECDHE-RSA-AES128-GCM-SHA256' : 'ECDHE-ECDSA-AES128-GCM-SHA256';
        await check(reference, initial, replacement, 'TLSv1.2', { cipher, expected: [family === replacement] });
      }
    }
  }
  for (const family of ['rsa', 'ec']) {
    const cipher = family === 'rsa' ? 'ECDHE-RSA-AES128-GCM-SHA256' : 'ECDHE-ECDSA-AES128-GCM-SHA256';
    await check(reference, ['rsa', 'ec'], null, 'TLSv1.2', { cipher, expected: [true] });
  }
  const rsaCipher = 'ECDHE-RSA-AES128-GCM-SHA256';
  const ecCipher = 'ECDHE-ECDSA-AES128-GCM-SHA256';
  for (const serverOrder of [false, true]) {
    await check(reference, ['rsa', 'ec'], null, 'TLSv1.2', {
      cipher: `${rsaCipher}:${ecCipher}`, clientCipher: `${ecCipher}:${rsaCipher}`,
      serverOrder, expected: [true], expectedCipher: serverOrder ? rsaCipher : ecCipher,
    });
  }
  await check(reference, 'rsa', 'ec', 'TLSv1.2', {
    cipher: 'ECDHE-ECDSA-AES128-GCM-SHA256', expected: [false], calls: 0,
  });
  await check(reference, 'rsa', 'rsa', 'TLSv1.2', { destroy: true, expected: [false] });
  await check(reference, 'ec', 'ec', 'TLSv1.2', { resume: true, clientAuth: true, expected: [true, true] });
  await check(reference, 'ec', null, 'TLSv1.2', { resume: true, fragment: true, expected: [true, true] });
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
