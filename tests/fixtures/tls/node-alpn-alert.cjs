'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const fixtures = process.argv[2];
const read = (name) => fs.readFileSync(path.join(fixtures, name));

async function client(port, version, write) {
  const socket = tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: read('test-cert.pem'),
    minVersion: version, maxVersion: version, ALPNProtocols: ['client'] });
  let failure;
  let writeFailure;
  if (write) socket.write('pending data', (error) => { writeFailure = error?.code; });
  socket.on('error', (error) => { failure = error.code; });
  await new Promise((resolve) => socket.once('close', resolve));
  assert.equal(failure, write ? 'EPROTO' : 'ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL');
  if (write) assert.equal(writeFailure, 'EPROTO');
}

async function run(clientBinary, version, write) {
  let failure;
  const server = tls.createServer({ key: read('test-key.pem'), cert: read('test-cert.pem'),
    minVersion: version, maxVersion: version, ALPNProtocols: ['server'] },
  () => { throw new Error('unexpected handshake success'); });
  server.on('tlsClientError', (error) => { failure = error.code; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const child = spawn(clientBinary, [__filename, fixtures, 'client',
                                       String(server.address().port), version, write ? 'write' : 'read'],
                        { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', (data) => { stderr += data; });
    const [status, signal] = await once(child, 'close');
    assert.equal(signal, null);
    assert.equal(status, 0, stderr);
    assert.equal(failure, 'ERR_SSL_NO_APPLICATION_PROTOCOL');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  if (process.argv[3] === 'client') {
    await client(Number(process.argv[4]), process.argv[5], process.argv[6] === 'write');
    return;
  }
  for (const binary of process.argv.slice(3)) {
    for (const version of ['TLSv1.2', 'TLSv1.3']) {
      for (const write of [false, true]) await run(binary, version, write);
    }
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
