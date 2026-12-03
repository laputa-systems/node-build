'use strict';
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const tls = require('node:tls');
const root = process.argv[2];
const key = fs.readFileSync(path.join(root, 'test-key.pem'));
const oneCert = fs.readFileSync(path.join(root, 'test-cert.pem'));
const cert = Buffer.concat(Array(20).fill(oneCert));

async function client(port, algorithm, clientAuth) {
  const options = { host: '127.0.0.1', port, rejectUnauthorized: false,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' };
  if (algorithm !== '-') options.certificateCompression = algorithm.split(',');
  if (clientAuth) Object.assign(options, { key, cert });
  const socket = tls.connect(options);
  socket.on('secureConnect', () => socket.write('x'));
  socket.on('data', () => socket.end());
  await once(socket, 'close');
}

async function measure(binary, serverAlg, clientAlg, clientAuth = false) {
  const options = { key, cert: clientAuth ? oneCert : cert, minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3', requestCert: clientAuth, rejectUnauthorized: false };
  if (serverAlg !== '-') options.certificateCompression = serverAlg.split(',');
  const server = tls.createServer(options, (socket) => socket.once('data', () => socket.end('y')));
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let incoming, upstream;
  const proxy = net.createServer((socket) => {
    incoming = socket;
    upstream = net.connect(server.address().port, '127.0.0.1');
    socket.pipe(upstream); upstream.pipe(socket);
    socket.on('error', () => {}); upstream.on('error', () => {});
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  try {
    const child = spawn(binary, [__filename, root, 'client', String(proxy.address().port),
      clientAlg, clientAuth ? 'yes' : 'no'], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', (data) => { stderr += data; });
    const [status, signal] = await once(child, 'close');
    assert.equal(signal, null); assert.equal(status, 0, stderr);
    return clientAuth ? incoming.bytesRead : incoming.bytesWritten;
  } finally {
    incoming?.destroy(); upstream?.destroy();
    await new Promise((resolve) => proxy.close(resolve));
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  if (process.argv[3] === 'client') return client(+process.argv[4], process.argv[5], process.argv[6] === 'yes');
  assert.deepEqual(tls.getCertificateCompressionAlgorithms(), ['zlib', 'brotli', 'zstd']);
  for (const input of [true, 'zlib']) assert.throws(() => tls.createSecureContext({ certificateCompression: input }), { code: 'ERR_INVALID_ARG_TYPE' });
  assert.throws(() => tls.createSecureContext({ certificateCompression: ['unknown'] }), { code: 'ERR_INVALID_ARG_VALUE' });
  assert.throws(() => tls.createSecureContext({ certificateCompression: ['zlib', 'zlib'] }), { code: 'ERR_CRYPTO_OPERATION_FAILED' });
  assert.throws(() => tls.createSecureContext({ maxVersion: 'TLSv1.2', certificateCompression: ['zlib'] }), { code: 'ERR_INVALID_ARG_VALUE' });
  tls.createSecureContext({ certificateCompression: [] });
  for (const binary of process.argv.slice(3)) {
    for (const clientAuth of [false, true]) {
      const baseline = await measure(binary, '-', '-', clientAuth);
      const ordered = await measure(binary, 'brotli,zlib', 'zlib,brotli', clientAuth);
      assert.ok(ordered < baseline * 0.7, `ordered clientAuth=${clientAuth}: ${ordered}/${baseline}`);
      for (const alg of ['zlib', 'brotli', 'zstd']) {
        const actual = await measure(binary, alg, alg, clientAuth);
        assert.ok(actual < baseline * 0.7, `${alg}, clientAuth=${clientAuth}: ${actual}/${baseline}`);
        const disabled = await measure(binary, alg, '-', clientAuth);
        if (clientAuth) assert.ok(disabled < baseline * 0.7, `default client ${alg}: ${disabled}/${baseline}`);
        else assert.ok(disabled > baseline * 0.9, `default client ${alg}: ${disabled}/${baseline}`);
        const absentServer = await measure(binary, '-', alg, clientAuth);
        assert.ok(absentServer > baseline * 0.9, `default server ${alg}: ${absentServer}/${baseline}`);
        const mismatch = await measure(binary, alg, alg === 'zlib' ? 'brotli' : 'zlib', clientAuth);
        assert.ok(mismatch > baseline * 0.9, `mismatched ${alg}: ${mismatch}/${baseline}`);
      }
    }
  }
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
