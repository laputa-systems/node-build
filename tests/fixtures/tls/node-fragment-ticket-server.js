'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
let count = 0;
const server = tls.createServer({ key: read('server-key.pem'), cert: read('server.pem'),
  minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2',
  SNICallback(_name, callback) {
    if (!this.setMaxSendFragment(count++ === 0 ? 512 : 16384))
      throw new Error('cannot configure TLS fragment size');
    callback(null, null);
  },
}, (socket) => socket.end('ok'));
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
process.on('SIGTERM', () => server.close(() => process.exit(0)));
