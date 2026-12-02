'use strict';

const assert = require('node:assert/strict');
const cluster = require('node:cluster');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const read = (name) => fs.readFileSync(path.join(__dirname, name));
const retired = { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' };
const ticketKeys = Buffer.alloc(48);

if (cluster.isPrimary) {
  const worker = cluster.fork();
  worker.once('message', (port) => {
    const socket = tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: read('ca.pem') });
    socket.setEncoding('utf8');
    let message = '';
    socket.on('data', (chunk) => { message += chunk; });
    socket.once('end', () => assert.equal(message, 'worker'));
  });
  worker.once('exit', (code, signal) => {
    assert.equal(signal, null);
    assert.equal(code, 0);
  });
} else {
  const options = { cert: read('server.pem'), key: read('server-key.pem') };
  for (const create of [tls.createServer, tls.createSecureContext]) {
    assert.throws(() => create({ ...options, ticketKeys }), retired);
    assert.throws(() => create({ ...options, ticketKeys: 'invalid' }), { code: 'ERR_INVALID_ARG_TYPE' });
  }
  const server = tls.createServer(options, (socket) => {
    socket.end('worker');
    server.close(() => process.disconnect());
  });
  assert.throws(() => server.getTicketKeys(), retired);
  assert.throws(() => server.setTicketKeys(ticketKeys), retired);
  server.listen(0, '127.0.0.1', () => process.send(server.address().port));
}
