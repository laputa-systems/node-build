'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const [role, dir, version, mode, port] = process.argv.slice(2);
const read = (name) => fs.readFileSync(path.join(dir, name));

if (role === 'server') {
  const server = https.createServer({
    key: read('server-key.pem'), cert: read('server.pem'),
    minVersion: version, maxVersion: version,
    ALPNCallback(info) {
      assert.equal(info.servername, 'localhost');
      assert.deepEqual(info.protocols, ['h2', 'http/1.1']);
      if (mode === 'select') return 'http/1.1';
    },
  }, (req, res) => res.end(req.socket.alpnProtocol));
  server.on('tlsClientError', () => {});
  server.listen(0, '127.0.0.1', () => process.stdout.write(`${server.address().port}\n`));
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
} else {
  const request = https.get({ host: '127.0.0.1', port: Number(port), servername: 'localhost',
                              ca: read('ca.pem'), minVersion: version, maxVersion: version,
                              ALPNProtocols: ['h2', 'http/1.1'] }, (res) => {
    let data = '';
    res.on('data', (chunk) => { data += chunk; });
    res.on('end', () => assert.equal(data, 'http/1.1'));
  });
  request.on('error', (error) => {
    if (mode !== 'reject') throw error;
    assert.equal(error.code, 'EPROTO');
  });
}
