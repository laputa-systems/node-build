'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));

async function client(port, version, schemes, alpn) {
  const socket = tls.connect({ host: '127.0.0.1', port, servername: 'localhost',
    ca: read('test-cert.pem'), sigalgs: schemes, minVersion: version, maxVersion: version,
    enableTrace: true, ALPNProtocols: alpn ? ['test'] : undefined });
  await once(socket, 'secureConnect');
  socket.end();
  await once(socket, 'close');
}

async function check(reference, version, schemes, expected, alpn) {
  const options = { key: read('test-key.pem'), cert: read('test-cert.pem'),
    sigalgs: schemes, minVersion: version, maxVersion: version };
  if (alpn) options.ALPNCallback = ({ protocols }) => protocols[0];
  const scratch = process.env.NODE_TRACE_SCRATCH || path.join(process.cwd(), '.work', 'tmp');
  fs.mkdirSync(scratch, { recursive: true });
  const directory = fs.mkdtempSync(path.join(scratch, 'sigalgs-trace-'));
  const server = tls.createServer(options, (socket) => socket.end());
  server.on('tlsClientError', () => {});
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const traceFile = path.join(directory, 'stderr');
    const fd = fs.openSync(traceFile, 'w');
    let child;
    try {
      child = spawn(reference, [__filename, dir, 'client', String(server.address().port), version, schemes, alpn ? '1' : '0'],
                    { stdio: ['ignore', 'ignore', fd] });
    } finally {
      fs.closeSync(fd);
    }
    const [code] = await once(child, 'close');
    const trace = fs.readFileSync(traceFile, 'utf8');
    assert.equal(code, 0, trace);
    const signed = trace.match(/Signature Algorithm: (rsa_pss_rsae_sha\d+) \(0x[0-9a-f]+\)/g) || [];
    assert.equal(signed.length, 1, trace);
    assert.match(signed[0], new RegExp(expected));
  } finally {
    try {
      if (server.listening) await new Promise((resolve) => server.close(resolve));
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  }
}

async function main() {
  if (process.argv[3] === 'client') {
    await client(Number(process.argv[4]), process.argv[5], process.argv[6], process.argv[7] === '1');
    return;
  }
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    for (const alpn of [false, true]) {
      await check(process.argv[3], version, 'RSA-PSS+SHA256:RSA-PSS+SHA384', 'rsa_pss_rsae_sha256', alpn);
      await check(process.argv[3], version, 'RSA-PSS+SHA384:RSA-PSS+SHA256', 'rsa_pss_rsae_sha384', alpn);
    }
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
