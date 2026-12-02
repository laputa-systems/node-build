'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const [mode, dir, version, port] = process.argv.slice(2);
const read = (name) => fs.readFileSync(path.join(dir, name));

function exportsFor(socket) {
  return [
    socket.exportKeyingMaterial(32, 'node test').toString('hex'),
    socket.exportKeyingMaterial(32, 'node test', Buffer.alloc(0)).toString('hex'),
    socket.exportKeyingMaterial(32, 'node test', Buffer.from([0, 1, 2, 255])).toString('hex'),
    socket.exportKeyingMaterial(64, 'label \u03bb', Buffer.from([7])).toString('hex'),
    socket.exportKeyingMaterial(32, 'a'.repeat(249)).toString('hex'),
  ];
}

if (mode === 'server') {
  const server = https.createServer({ key: read('server-key.pem'), cert: read('server.pem'),
                                      minVersion: version, maxVersion: version },
                                   (req, res) => res.end(JSON.stringify(exportsFor(req.socket))));
  server.listen(0, '127.0.0.1', () => process.stdout.write(`${server.address().port}\n`));
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
} else {
  let own;
  const request = https.get({ host: '127.0.0.1', port: Number(port), servername: 'localhost',
                              ca: read('ca.pem'), minVersion: version, maxVersion: version }, (res) => {
    let data = '';
    res.on('data', (chunk) => { data += chunk; });
    res.on('end', () => assert.deepEqual(own, JSON.parse(data)));
  });
  request.on('socket', (socket) => socket.on('secureConnect', () => { own = exportsFor(socket); }));
  request.on('error', (error) => { console.error(error); process.exitCode = 1; });
}
