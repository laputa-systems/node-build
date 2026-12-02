'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const [role, dir, port] = process.argv.slice(2);
if (role === 'server') {
  const server = tls.createServer({key: fs.readFileSync(path.join(dir, 'server-key.pem')),
                                   cert: fs.readFileSync(path.join(dir, 'server.pem'))},
                                  (socket) => socket.end('ok'));
  server.on('OCSPRequest', () => { throw new Error('unsolicited OCSP request'); });
  server.on('tlsClientError', (err) => { throw err; });
  server.listen(0, '127.0.0.1', () => console.log(server.address().port));
  server.on('connection', (socket) => socket.on('close', () => server.close()));
} else {
  const socket = tls.connect({host: '127.0.0.1', port: Number(port), rejectUnauthorized: false});
  let received = '';
  socket.on('data', (data) => { received += data; });
  socket.on('error', (err) => { throw err; });
  socket.on('end', () => { assert.equal(received, 'ok'); socket.end(); });
}
