'use strict';
const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const addon = require(process.argv[2]);
const file = (name) => path.join(__dirname, name);
const read = (name) => fs.readFileSync(file(name));
const rsa = { cert: read('../test-cert.pem'), key: read('../test-key.pem') };
const ec = { cert: read('server.pem'), key: read('server-key.pem') };

async function run(access) {
  const context = tls.createSecureContext(rsa);
  const exposed = access === 'external' ? context.context._external : context;
  const server = tls.createServer({ ...rsa, SNICallback: (_name, select) => select(null, context) },
                                  (socket) => socket.resume());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const clients = [];
  const connect = async (identity, serial) => {
    const client = tls.connect({ host: '127.0.0.1', port: server.address().port,
                                 servername: 'localhost', rejectUnauthorized: false });
    clients.push(client);
    await once(client, 'secureConnect');
    if (serial) assert.equal(client.getPeerCertificate().serialNumber, serial);
    else assert.equal(client.getPeerCertificate().fingerprint256, new X509Certificate(identity.cert).fingerprint256);
    return client;
  };
  try {
    const first = await connect(rsa);
    await connect(rsa);
    addon.install(exposed, file('server.pem'), file('server-key.pem'));
    const second = await connect(ec);
    await connect(ec);
    addon.changeSerial(exposed);
    await connect(ec, '2A');
    await connect(ec, '2A');
    context.context.setCert(rsa.cert);
    context.context.setKey(rsa.key);
    await connect(rsa);
    addon.install(exposed, file('server.pem'), file('server-key.pem'));
    await connect(ec);
    assert.equal(first.getPeerCertificate().fingerprint256, new X509Certificate(rsa.cert).fingerprint256);
    assert.equal(second.getPeerCertificate().fingerprint256, new X509Certificate(ec.cert).fingerprint256);
  } finally {
    for (const client of clients) client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function inPlaceOwnedCertificate(access, identity, keyFile) {
  const context = tls.createSecureContext(identity);
  const exposed = access === 'external' ? context.context._external : context;
  addon.installKey(exposed, file(keyFile));
  const server = tls.createServer({ ...identity, SNICallback: (_name, select) => select(null, context) },
                                  (socket) => socket.resume());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const clients = [];
  const connect = async () => {
    const client = tls.connect({ host: '127.0.0.1', port: server.address().port,
                                 servername: 'localhost', rejectUnauthorized: false });
    clients.push(client);
    await once(client, 'secureConnect');
    return client;
  };
  try {
    const original = await connect();
    assert.equal(original.getPeerCertificate().fingerprint256, new X509Certificate(identity.cert).fingerprint256);
    addon.changeSerial(exposed);
    assert.deepEqual(context.context.getCertificate(), new X509Certificate(identity.cert).raw);
    const changed = await connect();
    assert.equal(changed.getPeerCertificate().serialNumber, '2A');
    assert.equal((await connect()).getPeerCertificate().serialNumber, '2A');
    assert.equal(original.getPeerCertificate().fingerprint256, new X509Certificate(identity.cert).fingerprint256);
  } finally {
    for (const client of clients) client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function wireCount(server) {
      const child = spawn(process.argv[3], ['s_client', '-showcerts', '-connect',
                          `127.0.0.1:${server.address().port}`, '-servername', 'localhost'],
                          { stdio: ['pipe', 'pipe', 'ignore'] });
      let output = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk) => { output += chunk; });
      child.stdin.end();
      await once(child, 'close');
      return [...output.matchAll(/-----BEGIN CERTIFICATE-----/g)].length;
}

async function ownedEcChainMutation(access) {
  const context = tls.createSecureContext(ec);
  const exposed = access === 'external' ? context.context._external : context;
  const server = tls.createServer({ ...ec, SNICallback: (_name, select) => select(null, context) },
                                  (socket) => socket.end());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    assert.equal(await wireCount(server), 1);
    assert.equal(await wireCount(server), 1);
    addon.addChainCertificate(exposed, file('ca.pem'));
    assert.equal(await wireCount(server), 2);
    assert.equal(await wireCount(server), 2);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function noStaleSameLeafIssuer(access) {
  const context = tls.createSecureContext({ cert: Buffer.concat([ec.cert, read('ca.pem')]), key: ec.key });
  const exposed = access === 'external' ? context.context._external : context;
  addon.install(exposed, file('server.pem'), file('server-key.pem'));
  const server = tls.createServer({ ...ec, SNICallback: (_name, select) => select(null, context) },
                                  (socket) => socket.end());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    assert.equal(await wireCount(server), 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function noStaleIssuer(access) {
  const issuer = read('ca.pem');
  const context = tls.createSecureContext({ cert: Buffer.concat([ec.cert, issuer]), key: ec.key });
  const exposed = access === 'external' ? context.context._external : context;
  addon.install(exposed, file('../test-cert.pem'), file('../test-key.pem'));
  const server = tls.createServer({ ...rsa, SNICallback: (_name, select) => select(null, context) },
                                  (socket) => socket.end());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    assert.equal(await wireCount(server), 1);
    addon.addChainCertificate(exposed, file('ca.pem'));
    assert.equal(await wireCount(server), 2);
    assert.equal(await wireCount(server), 2);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  for (const access of ['exported', 'external']) {
    if (!process.argv.includes('--issuer-only') && !process.argv.includes('--same-leaf-only')) {
      await run(access);
      await inPlaceOwnedCertificate(access, rsa, '../test-key.pem');
      await inPlaceOwnedCertificate(access, ec, 'server-key.pem');
      await ownedEcChainMutation(access);
    }
    if (!process.argv.includes('--same-leaf-only')) await noStaleIssuer(access);
    await noStaleSameLeafIssuer(access);
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
