'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { spawn } = require('node:child_process');
const fixtures = process.argv[2];
const load = (name) => fs.readFileSync(path.join(fixtures, name));
const mode = process.argv[3];
const version = process.argv[4];
const scenario = process.argv[5];
const cipherA = 'ECDHE-ECDSA-AES128-GCM-SHA256';
const cipherB = 'ECDHE-ECDSA-AES256-GCM-SHA384';
if (mode === 'client') {
  const socket = tls.connect({ host: '127.0.0.1', port: +process.argv[6], ca: load('ca.pem'),
    checkServerIdentity: () => undefined, minVersion: version, maxVersion: version,
    ...(scenario === 'cipher' ? { ciphers: cipherB } : {}) });
  socket.on('secureConnect', () => { if (scenario === 'relaxed') socket.end(); });
  socket.on('error', (error) => console.log(JSON.stringify({ error: error.code || error.message })));
  socket.on('close', () => { if (scenario === 'relaxed') console.log(JSON.stringify({ error: null })); });
} else {
  const peer = process.argv[6];
  const result = { serverError: null, serverSecure: false, serverAuthorized: null, client: null };
  const server = tls.createServer({ key: load('server-key.pem'), cert: load('server.pem'), ca: load('client-ca.pem'),
    requestCert: true, rejectUnauthorized: scenario !== 'relaxed', minVersion: version, maxVersion: version,
    ...(scenario === 'cipher' ? { ciphers: cipherA } : {}) });
  const timer = setTimeout(() => { console.error('wire test timed out'); process.exit(1); }, 10000);
  server.on('secureConnection', (socket) => { result.serverSecure = true; result.serverAuthorized = socket.authorized; socket.end(); });
  server.on('tlsClientError', (error) => { result.serverError = error.code || error.message; });
  server.on('error', (error) => { console.error(error); process.exit(1); });
  server.listen(0, '127.0.0.1', () => {
    const child = spawn(peer, [__filename, fixtures, 'client', version, scenario, String(server.address().port)], { stdio: ['ignore', 'pipe', 'inherit'] });
    let output = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (data) => { output += data; });
    child.on('error', (error) => { console.error(error); process.exit(1); });
    child.on('close', (code) => {
      if (code !== 0) { console.error(`peer exited ${code}`); process.exit(1); }
      try { result.client = JSON.parse(output.trim()); } catch { console.error(`bad peer output: ${output}`); process.exit(1); }
      server.close(() => { clearTimeout(timer); console.log(JSON.stringify(result)); });
    });
  });
}
