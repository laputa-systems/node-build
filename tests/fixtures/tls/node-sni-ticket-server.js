'use strict';

const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
const alternate = tls.createSecureContext({ key: read('rogue-server-key.pem'), cert: read('rogue-server.pem') });
const server = tls.createServer({
  key: read('server-key.pem'), cert: read('server.pem'),
  minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2',
  SNICallback(name, callback) { setImmediate(() => callback(null, alternate)); },
}, (socket) => socket.end());
server.on('tlsClientError', () => {});
server.listen(0, '127.0.0.1', () => process.stdout.write(`${server.address().port}\n`));
process.on('SIGTERM', () => server.close(() => process.exit(0)));
