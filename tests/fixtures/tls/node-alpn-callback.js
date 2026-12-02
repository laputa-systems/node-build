'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const dir = process.argv[2];
const marker = process.argv[3];
const read = (name) => fs.readFileSync(path.join(dir, name));

async function check(mode, version) {
  let calls = 0;
  const clientLogs = [];
  const serverLogs = [];
  const server = https.createServer({
    key: read('server-key.pem'), cert: read('server.pem'),
    minVersion: version, maxVersion: version,
    ALPNCallback(info) {
      calls++;
      assert.equal(info.servername, 'localhost');
      assert.deepEqual(info.protocols, ['h2', 'http/1.1']);
      if (mode === 'select') return 'http/1.1';
      if (mode === 'invalid') return 'missing';
      if (mode === 'throw') throw new Error('callback failed');
    },
  }, (req, res) => res.end(req.socket.alpnProtocol || 'none'));
  server.on('tlsClientError', () => {});
  server.on('keylog', (line) => serverLogs.push(line.toString()));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve) => {
      const options = { host: '127.0.0.1', port: server.address().port, servername: 'localhost',
                        ca: read('ca.pem'), minVersion: version, maxVersion: version,
                        agent: false };
      if (mode !== 'none') options.ALPNProtocols = ['h2', 'http/1.1'];
      const request = https.get(options, (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => resolve({ data }));
      });
      request.on('socket', (socket) => socket.on('keylog', (line) => clientLogs.push(line.toString())));
      request.on('error', (error) => resolve({ error }));
    });
    if (mode === 'select') {
      assert.equal(result.data, 'http/1.1');
      assert.equal(calls, 1);
      assert.ok(clientLogs.length > 0);
      assert.deepEqual(clientLogs.sort(), serverLogs.sort());
    } else if (mode === 'none') {
      assert.equal(result.data, 'none');
      assert.equal(calls, 0);
      assert.ok(clientLogs.length > 0);
      assert.deepEqual(clientLogs.sort(), serverLogs.sort());
    } else {
      assert.ok(result.error, mode);
      assert.equal(calls, 1);
      if (mode === 'reject') assert.equal(result.error.code, 'EPROTO');
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    for (const mode of ['select', 'none', 'reject', 'invalid', 'throw']) {
      if (!process.env.NODE_TEST_MODE || process.env.NODE_TEST_MODE === mode) await check(mode, version);
    }
  }
  if (process.env.NODE_RUSTLS_CONTRACT === '1') {
    const marks = fs.readFileSync(marker, 'utf8');
    assert.match(marks, /rustls-client-handshake/);
    assert.match(marks, /rustls-server-handshake/);
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
