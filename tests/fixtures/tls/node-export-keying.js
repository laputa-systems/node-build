'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const dir = process.argv[2];
const marker = process.argv[3];
const read = (name) => fs.readFileSync(path.join(dir, name));
const context = Buffer.from([0, 1, 2, 255]);
const large = Buffer.alloc(65536, 3);

function exportsFor(socket, version) {
  const result = {
    absent: socket.exportKeyingMaterial(32, 'node test').toString('hex'),
    empty: socket.exportKeyingMaterial(32, 'node test', Buffer.alloc(0)).toString('hex'),
    context: socket.exportKeyingMaterial(32, 'node test', context).toString('hex'),
    other: socket.exportKeyingMaterial(32, 'other label', context).toString('hex'),
    unicode: socket.exportKeyingMaterial(32, 'label \u03bb', context).toString('hex'),
    emptyLabel: socket.exportKeyingMaterial(32, '', context).toString('hex'),
    max: socket.exportKeyingMaterial(32, 'node test', Buffer.alloc(65535, 3)).toString('hex'),
  };
  if (version === 'TLSv1.2') {
    assert.throws(() => socket.exportKeyingMaterial(32, 'node test', large),
                  { code: 'ERR_SSL_PASSED_INVALID_ARGUMENT', library: 'SSL routines',
                    reason: 'passed invalid argument' });
  } else {
    result.large = socket.exportKeyingMaterial(32, 'node test', large).toString('hex');
    result.maxLabel = socket.exportKeyingMaterial(32, 'a'.repeat(249)).toString('hex');
    assert.throws(() => socket.exportKeyingMaterial(32, 'a'.repeat(250)),
                  { code: 'ERR_SSL_TLS_ILLEGAL_EXPORTER_LABEL', library: 'SSL routines',
                    reason: 'tls illegal exporter label' });
    const limit = socket.getCipher().name.includes('SHA384') ? 12240 : 8160;
    assert.equal(socket.exportKeyingMaterial(limit, 'node test').length, limit);
    assert.throws(() => socket.exportKeyingMaterial(limit + 1, 'node test'),
                  { code: 'ERR_SSL_INTERNAL_ERROR', library: 'SSL routines', reason: 'internal error' });
  }
  assert.notEqual(result.absent, result.context);
  assert.notEqual(result.context, result.other);
  if (version === 'TLSv1.2') assert.notEqual(result.absent, result.empty);
  assert.throws(() => socket.exportKeyingMaterial(0, 'node test'), { code: 'ERR_OUT_OF_RANGE' });
  return result;
}

async function check(version) {
  const server = https.createServer({ key: read('server-key.pem'), cert: read('server.pem'),
                                      minVersion: version, maxVersion: version },
                                   (req, res) => res.end(JSON.stringify(exportsFor(req.socket, version))));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve, reject) => {
      let client;
      const request = https.get({ host: '127.0.0.1', port: server.address().port,
                                  servername: 'localhost', ca: read('ca.pem'),
                                  minVersion: version, maxVersion: version }, (response) => {
        let data = '';
        response.on('data', (chunk) => { data += chunk; });
        response.on('end', () => resolve({ client, server: JSON.parse(data) }));
      });
      request.on('socket', (socket) => {
        assert.throws(() => socket.exportKeyingMaterial(32, 'node test'), { code: 'ERR_TLS_INVALID_STATE' });
        socket.on('secureConnect', () => { client = exportsFor(socket, version); });
      });
      request.on('error', reject);
    });
    assert.deepEqual(result.client, result.server);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  await check('TLSv1.2');
  await check('TLSv1.3');
  if (process.env.NODE_RUSTLS_CONTRACT === '1') {
    const marks = fs.readFileSync(marker, 'utf8');
    assert.match(marks, /rustls-client-handshake/);
    assert.match(marks, /rustls-server-handshake/);
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
