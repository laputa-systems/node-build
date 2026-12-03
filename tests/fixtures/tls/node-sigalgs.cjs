'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { once } = require('node:events');

const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));

async function client(port, version, sigalgs, clientAuth) {
  const socket = tls.connect({ host: '127.0.0.1', port, servername: 'localhost',
    minVersion: version, maxVersion: version, sigalgs: sigalgs === "default" ? undefined : sigalgs,
    ca: [read('test-cert.pem'), read('tls/ca.pem')],
    key: clientAuth ? read('tls/client-key.pem') : undefined,
    cert: clientAuth ? read('tls/client.pem') : undefined });
  try {
    await once(socket, 'secureConnect');
  } catch (error) {
    process.stdout.write(JSON.stringify({ error: error.code }));
    socket.destroy();
    return;
  }
  process.stdout.write(JSON.stringify({ shared: socket.getSharedSigalgs() }));
  socket.resume();
  await once(socket, 'close');
}

async function runClient(binary, port, version, sigalgs, clientAuth) {
  const child = spawn(binary, [__filename, dir, 'client', String(port), version,
                               sigalgs, clientAuth ? '1' : '0']);
  let output = '';
  let error = '';
  child.stdout.setEncoding('utf8').on('data', (data) => { output += data; });
  child.stderr.setEncoding('utf8').on('data', (data) => { error += data; });
  const [status] = await once(child, 'close');
  assert.equal(status, 0, error);
  return JSON.parse(output);
}

async function check(clientBinary, version, identity, clientSigalgs, serverSigalgs, expected, clientAuth = false, expectedServerError = 'ERR_SSL_NO_SHARED_SIGNATURE_ALGORITHMS') {
  let serverResult;
  const rsa = identity === 'rsa';
  const server = tls.createServer({
    key: read(rsa ? 'test-key.pem' : 'tls/server-key.pem'),
    cert: read(rsa ? 'test-cert.pem' : 'tls/server.pem'),
    ca: read('tls/client-ca.pem'), requestCert: clientAuth, rejectUnauthorized: clientAuth,
    minVersion: version, maxVersion: version, sigalgs: serverSigalgs,
  }, (socket) => {
    serverResult = { shared: socket.getSharedSigalgs(), authorized: socket.authorized };
    socket.end();
  });
  server.on('tlsClientError', (error) => { serverResult = { error: error.code }; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await runClient(clientBinary, server.address().port, version, clientSigalgs, clientAuth);
    if (expected) {
      assert.deepEqual(result, { shared: clientAuth ? expected : [] });
      assert.deepEqual(serverResult.shared, expected);
      if (clientAuth) assert.equal(serverResult.authorized, true);
    } else {
      assert.equal(result.error, 'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE');
      assert.equal(serverResult.error, expectedServerError);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function checkDefaultClientAuth(clientBinary, version) {
  const server = tls.createServer({
    key: read('test-key.pem'), cert: read('test-cert.pem'),
    ca: read('tls/client-ca.pem'), requestCert: true, rejectUnauthorized: true,
    minVersion: version, maxVersion: version,
  }, (socket) => socket.end());
  server.on('tlsClientError', (error) => { throw error; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await runClient(clientBinary, server.address().port, version, 'default', true);
    assert(result.shared.includes('RSA-PSS+SHA256'));
    assert(result.shared.includes('ECDSA+SHA256'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  if (process.argv[3] === 'client') {
    await client(Number(process.argv[4]), process.argv[5], process.argv[6], process.argv[7] === '1');
    return;
  }
  const reference = process.argv[3];
  const product = process.argv[4];
  for (const binary of [reference, product]) {
    for (const version of ['TLSv1.2', 'TLSv1.3']) {
      await checkDefaultClientAuth(binary, version);
      await check(binary, version, 'rsa', 'RSA-PSS+SHA384', 'RSA-PSS+SHA384', ['RSA-PSS+SHA384']);
      await check(binary, version, 'ec', 'RSA-PSS+SHA256:ECDSA+SHA256',
                  'ECDSA+SHA256:RSA-PSS+SHA256', ['ECDSA+SHA256', 'RSA-PSS+SHA256']);
      await check(binary, version, 'ec', 'ECDSA+SHA256:RSA-PSS+SHA256',
                  'RSA-PSS+SHA256:ECDSA+SHA256', ['RSA-PSS+SHA256', 'ECDSA+SHA256']);
      await check(binary, version, 'ec', 'RSA-PSS+SHA384', 'ECDSA+SHA256', null);
      await check(binary, version, 'ec', 'RSA-PSS+SHA256', 'RSA-PSS+SHA256', null, false,
                  version === 'TLSv1.2' ? 'ERR_SSL_NO_SHARED_CIPHER' : 'ERR_SSL_NO_SUITABLE_SIGNATURE_ALGORITHM');
      await check(binary, version, 'ec', 'RSA-PSS+SHA384:ECDSA+SHA256',
                  'ECDSA+SHA384:RSA-PSS+SHA256', null);
      await check(binary, version, 'ec', 'ECDSA+SHA256:RSA-PSS+SHA256',
                  'ECDSA+SHA256:RSA-PSS+SHA256', ['ECDSA+SHA256', 'RSA-PSS+SHA256'], true);
      await check(binary, version, 'ec', 'ECDSA+SHA256:RSA-PSS+SHA256',
                  'RSA-PSS+SHA256:ECDSA+SHA256', ['RSA-PSS+SHA256', 'ECDSA+SHA256'], true);
      await check(binary, version, 'ec', 'RSA-PSS+SHA256:RSA+SHA256:ECDSA+SHA256',
                  'RSA-PSS+SHA256:RSA+SHA256:ECDSA+SHA256', ['RSA-PSS+SHA256', 'RSA+SHA256', 'ECDSA+SHA256'], true);
    }
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
