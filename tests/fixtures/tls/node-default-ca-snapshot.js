'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const [fixtures, caFile] = process.argv.slice(2);
const read = name => fs.readFileSync(path.join(fixtures, name + '.pem'));

async function connectWith(context, identity) {
  const server = tls.createServer({ cert: read(identity), key: read(identity + '-key') },
                                  socket => socket.end());
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await new Promise((resolve, reject) => {
      const socket = tls.connect({ host: '127.0.0.1', port: server.address().port,
                                   servername: 'localhost', secureContext: context });
      socket.on('secureConnect', () => assert.equal(socket.authorized, true));
      socket.on('error', reject);
      socket.on('end', resolve);
      socket.resume();
    });
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

async function run() {
  fs.writeFileSync(caFile, read('ca'));
  const original = tls.createSecureContext();
  fs.writeFileSync(caFile, read('rogue-ca'));
  const detached = tls.createSecureContext({ allowPartialTrustChain: true });
  fs.unlinkSync(caFile);
  await connectWith(original, 'server');
  await connectWith(detached, 'rogue-server');
}

run().catch(error => { console.error(error); process.exitCode = 1; });
