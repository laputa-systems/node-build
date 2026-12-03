'use strict';

const assert = require('node:assert/strict');
const { createPrivateKey, X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const read = (name) => fs.readFileSync(path.join(__dirname, name));
const rsa = { cert: read('../test-cert.pem'), key: read('../test-key.pem') };
const ec = { cert: read('server.pem'), key: read('server-key.pem') };
const keyMismatch = {
  message: 'error:05800074:x509 certificate routines::key values mismatch',
  library: 'x509 certificate routines', reason: 'key values mismatch', code: 'ERR_OSSL_X509_KEY_VALUES_MISMATCH',
};

async function expectPeer(context, identity, issuer, defaultIdentity = identity === rsa ? ec : rsa) {
  const server = tls.createServer({
    ...defaultIdentity,
    SNICallback: (_name, select) => select(null, context),
  }, (peer) => peer.end());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = tls.connect({
    host: '127.0.0.1', port: server.address().port,
    servername: 'localhost', rejectUnauthorized: false,
  });
  try {
    await once(client, 'secureConnect');
    const peer = client.getPeerCertificate(true);
    assert.deepEqual(peer.raw, new X509Certificate(identity.cert).raw);
    if (issuer) assert.deepEqual(peer.issuerCertificate.raw, new X509Certificate(issuer).raw);
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function expectClientIdentity(context, expected) {
  const server = tls.createServer({ ...ec, ca: read('client-ca.pem'), requestCert: true, rejectUnauthorized: false }, (peer) => {
    const cert = peer.getPeerCertificate();
    if (expected) assert.deepEqual(cert.raw, new X509Certificate(expected.cert).raw);
    else assert.deepEqual(cert, {});
    peer.end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const client = tls.connect({
      host: '127.0.0.1', port: server.address().port,
      secureContext: context, servername: 'localhost',
    });
    try {
      await once(client, 'secureConnect');
      client.resume();
      await once(client, 'end');
    } finally {
      client.destroy();
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  const passphrase = 'test RSA identity';
  const privateKey = createPrivateKey(rsa.key);
  const key = privateKey.export({
    type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase,
  });
  await expectPeer(tls.createSecureContext({ cert: rsa.cert, key, passphrase }), rsa);

  const pkcs1 = privateKey.export({ type: 'pkcs1', format: 'pem' });
  await expectPeer(tls.createSecureContext({ cert: rsa.cert, key: pkcs1 }), rsa);

  const ecKey = createPrivateKey(ec.key);
  const encryptedEc = ecKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase });
  const ecContext = tls.createSecureContext({ cert: ec.cert, key: encryptedEc, passphrase });
  await expectPeer(ecContext, ec);
  const issuer = read('ca.pem');
  ecContext.context.setCert(Buffer.concat([ec.cert, issuer]));
  await expectPeer(ecContext, ec, issuer);
  assert.throws(() => ecContext.context.setCert(Buffer.from('invalid certificate')));
  await expectPeer(ecContext, ec, issuer);
  assert.throws(() => ecContext.context.setKey(read('rogue-server-key.pem')),
    keyMismatch);
  await expectPeer(ecContext, ec, issuer);
  ecContext.context.setCert(read('rogue-server.pem'));
  ecContext.context.setCert(ec.cert);
  await assert.rejects(expectPeer(ecContext, ec), { code: 'ECONNRESET' });
  ecContext.context.setKey(ecKey.export({ type: 'sec1', format: 'pem' }));
  await expectPeer(ecContext, ec);

  const other = { cert: read('client.pem'), key: read('client-key.pem') };
  const kept = tls.createSecureContext(rsa);
  assert.throws(() => kept.context.setKey(other.key), keyMismatch);
  await expectPeer(kept, rsa);
  kept.context.setCert(other.cert);
  kept.context.setCert(rsa.cert);
  await assert.rejects(expectPeer(kept, rsa), { code: 'ECONNRESET' });

  const late = tls.createSecureContext();
  late.context.setKey(rsa.key);
  late.context.setCert(rsa.cert);
  await expectPeer(late, rsa);

  for (const pem of [
    ecKey.export({ type: 'sec1', format: 'pem' }),
    ecKey.export({ type: 'pkcs8', format: 'pem' }),
    encryptedEc,
  ]) {
    for (const existing of [undefined, other]) {
      const pending = tls.createSecureContext({ ...existing, ca: issuer });
      pending.context.setKey(pem, passphrase);
      await expectClientIdentity(pending, existing);
      pending.context.setCert(ec.cert);
      await expectPeer(pending, ec);
    }
  }

  const switched = tls.createSecureContext(rsa);
  switched.context.setKey(encryptedEc, passphrase);
  await expectPeer(switched, ec, undefined, ec);
  switched.context.setKey(rsa.key);
  await expectPeer(switched, rsa);
  switched.context.setCert(ec.cert);
  await expectPeer(switched, ec);

  for (const [first, second] of [[rsa, ec], [ec, rsa]]) {
    const context = tls.createSecureContext(first);
    await expectPeer(context, first);
    context.context.setCert(second.cert);
    context.context.setKey(second.key);
    await expectPeer(context, second);
    context.context.setCert(first.cert);
    await expectPeer(context, first);

    const multiple = tls.createSecureContext({
      cert: [first.cert, second.cert], key: [first.key, second.key],
    });
    await expectPeer(multiple, second);

    for (const keys of [[second.key, first.key], [first.key]]) {
      const inactive = tls.createSecureContext({
        cert: [first.cert, second.cert], key: keys,
      });
      await expectPeer(inactive, first);
    }
  }
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
