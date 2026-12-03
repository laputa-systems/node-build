'use strict';
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { X509Certificate } = require('node:crypto');
const root = process.argv[2];
const key = fs.readFileSync(path.join(root, 'test-key.pem'));
const oneCert = fs.readFileSync(path.join(root, 'test-cert.pem'));
const entry = new X509Certificate(oneCert).raw.length + 5;

async function client(port, compressed, oversized) {
  const socket = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
    ...(compressed ? { certificateCompression: ['zlib'] } : {}) });
  let code;
  let connected = false;
  socket.on('secureConnect', () => { connected = true; socket.end(); });
  socket.on('error', (error) => { code = error.code; });
  await new Promise((resolve) => socket.once('close', resolve));
  if (oversized) assert.equal(code, 'ERR_SSL_EXCESSIVE_MESSAGE_SIZE');
  else assert.equal(connected, true, `handshake failed: ${code}`);
}
async function run(binary, compressed, oversized) {
  // TLS 1.3 Certificate body is context(1) + list length(3) + entries.
  const maximum = Math.floor((100 * 1024 - 4) / entry);
  const count = oversized ? maximum + 1 : maximum;
  const cert = Buffer.concat(Array(count).fill(oneCert));
  const server = tls.createServer({ key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
    ...(compressed ? { certificateCompression: ['zlib'] } : {}) }, (socket) => socket.end());
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const child = spawn(binary, [__filename, root, 'client', String(server.address().port),
      compressed ? 'yes' : 'no', oversized ? 'yes' : 'no'], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', (data) => { stderr += data; });
    const [status, signal] = await once(child, 'close');
    assert.equal(signal, null); assert.equal(status, 0, stderr);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}
async function main() {
  if (process.argv[3] === 'client') return client(+process.argv[4], process.argv[5] === 'yes', process.argv[6] === 'yes');
  for (const binary of process.argv.slice(3)) for (const compressed of [false, true]) {
    await run(binary, compressed, false);
    await run(binary, compressed, true);
  }
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
