'use strict';

const assert = require('node:assert/strict');
const { fork } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

async function serve(version, group) {
  const read = (name) => fs.readFileSync(path.join(__dirname, name));
  const server = tls.createServer({
    key: read('server-key.pem'), cert: read('server.pem'),
    minVersion: version, maxVersion: version, ecdhCurve: group,
  }, (socket) => {
    assert.equal(socket.getEphemeralKeyInfo(), null);
    socket.end();
    server.close(() => process.disconnect());
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  process.send(server.address().port);
}

async function probe(reference) {
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    const groups = [['X25519', 253], ['prime256v1', 256], ['secp384r1', 384]];
    if (version === 'TLSv1.3') groups.push(['X25519MLKEM768', undefined]);
    for (const [group, size] of groups) {
      const peer = fork(__filename, ['serve', version, group], { execPath: reference });
      const exited = once(peer, 'exit');
      try {
        const [port] = await once(peer, 'message');
        const client = tls.connect({ port, host: '127.0.0.1', servername: 'localhost',
          ca: fs.readFileSync(path.join(__dirname, 'ca.pem')), minVersion: version,
          maxVersion: version });
        await once(client, 'secureConnect');
        const actual = client.getEphemeralKeyInfo();
        client.resume();
        await once(client, 'close');
        assert.deepEqual(actual, size === undefined ? { type: 'TLSGroup', name: group, size } :
          { type: 'ECDH', name: group, size }, version + ' ' + group);
        assert.equal((await exited)[0], 0);
      } finally {
        if (peer.exitCode === null) peer.kill();
      }
    }
  }
}

const [, , mode, ...args] = process.argv;
(mode === 'serve' ? serve(...args) : probe(mode)).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
