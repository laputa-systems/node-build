'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const fixtures = process.argv[2];
const read = (name) => fs.readFileSync(path.join(fixtures, name), 'utf8');
const ca = read('ca.pem');
const rogue = read('rogue-ca.pem');
const server = tls.createServer({ cert: read('server.pem'), key: read('server-key.pem') },
                                (socket) => socket.end('ok'));

function connect(context) {
  return new Promise((resolve) => {
    const socket = tls.connect({ port: server.address().port, host: '127.0.0.1',
                                 servername: 'localhost', secureContext: context });
    socket.once('secureConnect', () => { socket.destroy(); resolve(true); });
    socket.once('error', () => resolve(false));
  });
}

async function run() {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const explicit = tls.createSecureContext({ ca });
    const empty = tls.createSecureContext({ ca: [] });
    const mixed = tls.createSecureContext({ ca: `${rogue}\nignored text\n${ca}` });
    assert.equal(await connect(explicit), true);
    assert.equal(await connect(empty), false);
    assert.equal(await connect(mixed), true);

    const added = tls.createSecureContext({ ca: rogue });
    assert.equal(await connect(added), false);
    added.context.addCACert(ca);
    assert.equal(await connect(added), true);

    tls.setDefaultCACertificates([ca]);
    const firstDefault = tls.createSecureContext();
    assert.equal(await connect(firstDefault), true);
    tls.setDefaultCACertificates([rogue]);
    const secondDefault = tls.createSecureContext();
    assert.equal(await connect(firstDefault), true);
    assert.equal(await connect(secondDefault), false);
    assert.equal(await connect(explicit), true);
    assert.equal(await connect(empty), false);
    tls.setDefaultCACertificates([rogue]);
    const oldA = tls.createSecureContext();
    const oldB = tls.createSecureContext();
    tls.setDefaultCACertificates([ca]);
    oldA.context.addCACert(ca);
    assert.equal(await connect(oldA), true);
    assert.equal(await connect(oldB), true);
    if (process.env.NODE_RUSTLS_TRUST_STATE === '1') {
      const replaced = tls.createSecureContext({ ca: rogue });
      replaced.context.addRootCerts();
      replaced.context.addCACert(ca);
      assert.equal(await connect(replaced), true);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
