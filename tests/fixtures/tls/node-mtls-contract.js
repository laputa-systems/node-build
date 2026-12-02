'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');

const dir = process.argv[2];
const marker = process.argv[3];
const read = (name) => fs.readFileSync(path.join(dir, name));
const server = https.createServer({
  cert: read('server.pem'), key: read('server-key.pem'), ca: read('client-ca.pem'),
  requestCert: true, rejectUnauthorized: true,
}, (req, res) => {
  assert.equal(req.socket.authorized, true);
  assert.match(req.socket.getPeerCertificate().subject.CN, /Node Build Test Client/);
  res.end('mutual TLS');
});
const serverKeyLog = [];
const clientKeyLog = [];
server.on('keylog', (line) => { serverKeyLog.push(line.toString()); });
server.on('tlsClientError', () => {});

function request(port, identity) {
  return new Promise((resolve) => {
    const req = https.get({
      host: '127.0.0.1', port, agent: false, ca: read('ca.pem'),
      servername: 'localhost', ...identity,
    }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve({ body }));
    });
    req.on('socket', (socket) => {
      socket.on('keylog', (line) => { clientKeyLog.push(line.toString()); });
    });
    req.on('error', (error) => resolve({ error }));
  });
}

async function run() {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const good = await request(port, { cert: read('client.pem'), key: read('client-key.pem') });
    assert.equal(good.body, 'mutual TLS');
    assert.ok(serverKeyLog.length > 0 && clientKeyLog.length > 0);
    assert.ok(serverKeyLog.every((line) => /^[A-Z0-9_]+ [0-9a-f]+ [0-9a-f]+\n$/.test(line)));
    assert.ok(serverKeyLog.some((line) => clientKeyLog.includes(line)));
    const missing = await request(port, {});
    assert.ok(missing.error);
    const wrong = await request(port, { cert: read('server.pem'), key: read('server-key.pem') });
    assert.ok(wrong.error);
    const marks = fs.readFileSync(marker, 'utf8').split('\n');
    assert.ok(marks.includes('rustls-server-handshake'));
    assert.ok(marks.includes('rustls-client-handshake'));
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
