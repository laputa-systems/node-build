'use strict';
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const fixtures = process.argv[2];
const read = (name) => fs.readFileSync(path.join(fixtures, name));

async function client(port, version, groups, expected) {
  const socket = tls.connect({ host: '127.0.0.1', port, servername: 'localhost',
    ca: read('test-cert.pem'), minVersion: version, maxVersion: version, ecdhCurve: groups, ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_128_GCM_SHA256' });
  let result = 'rejected';
  socket.on('secureConnect', () => { result = socket.getEphemeralKeyInfo().name; socket.end(); });
  socket.on('error', () => { result = 'rejected'; });
  await new Promise((resolve) => socket.once('close', resolve));
  assert.equal(result, expected);
}

async function run(clientBinary, version, serverGroups, clientGroups, expected) {
  const server = tls.createServer({ key: read('test-key.pem'), cert: read('test-cert.pem'),
    minVersion: version, maxVersion: version, ecdhCurve: serverGroups, ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_128_GCM_SHA256' }, (socket) => socket.end());
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const child = spawn(clientBinary, [__filename, fixtures, 'client', String(server.address().port),
      version, clientGroups, expected], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', (data) => { stderr += data; });
    const [status, signal] = await once(child, 'close');
    assert.equal(signal, null);
    assert.equal(status, 0, stderr);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  if (process.argv[3] === 'client') {
    await client(Number(process.argv[4]), ...process.argv.slice(5));
    return;
  }
  for (const name of ['bogus', 'X25519:bogus', 'X25519:']) {
    assert.throws(() => tls.createSecureContext({ ecdhCurve: name }), { code: 'ERR_CRYPTO_OPERATION_FAILED' });
  }
  if (process.env.NODE_GROUPS_RESTRICTED) {
    assert.throws(() => tls.createSecureContext({ ecdhCurve: 'P-521' }),
                  { code: 'ERR_CRYPTO_OPERATION_FAILED' });
  }
  for (const binary of process.argv.slice(3)) {
    for (const version of ['TLSv1.2', 'TLSv1.3']) {
      for (const [server, client, expected] of [
        ['auto', 'X25519', 'X25519'],
        ['X25519', 'auto', 'X25519'],
        ['P-256', 'prime256v1', 'prime256v1'],
        ['secp384r1', 'P-384', 'secp384r1'],
        ['X25519:P-256', 'P-256', 'prime256v1'],
        ['P-256:X25519', 'X25519', 'X25519'],
        ['P-256:X25519', 'P-256:X25519', 'prime256v1'],
        ['X25519:P-256', 'X25519:P-256', 'X25519'],
        ['P-256:X25519', 'X25519:P-256', version === 'TLSv1.2' ? 'prime256v1' : 'X25519'],
        ['X25519:P-256', 'P-256:X25519', version === 'TLSv1.2' ? 'X25519' : 'prime256v1'],
        ['X25519:X25519', 'X25519', 'X25519'],
        ['X25519', 'P-256', 'rejected'],
      ]) await run(binary, version, server, client, expected);
      if (version === 'TLSv1.3') {
        await run(binary, version, 'X25519MLKEM768', 'X25519MLKEM768', 'X25519MLKEM768');
      }
    }
  }
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
