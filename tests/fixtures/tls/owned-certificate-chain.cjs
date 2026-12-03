'use strict';
const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const read = (name) => fs.readFileSync(path.join(__dirname, name));
const leaf = read('server.pem');
const key = read('server-key.pem');
const issuer = read('ca.pem');

async function check(context, expectIssuer) {
  const server = tls.createServer({ key, cert: leaf, SNICallback: (_name, select) => select(null, context) },
                                  (socket) => socket.end());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: 'localhost', rejectUnauthorized: false });
  try {
    await once(client, 'secureConnect');
    const peer = client.getPeerCertificate(true);
    assert.deepEqual(peer.raw, new X509Certificate(leaf).raw);
    if (expectIssuer) assert.deepEqual(peer.issuerCertificate.raw, new X509Certificate(issuer).raw);
    else assert.equal(peer.issuerCertificate, undefined);
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  const certificates = [Buffer.concat([leaf, issuer]), leaf];
  if (!process.argv.includes('--no-fallback')) certificates.push(Buffer.concat([Buffer.from('comment\n'), leaf, issuer]));
  for (const cert of certificates) {
    const context = tls.createSecureContext({ key, cert, ca: issuer });
    const nativeCert = context.context.getCertificate();
    assert.deepEqual(nativeCert, new X509Certificate(leaf).raw);
    const expectIssuer = cert.length !== leaf.length || !process.argv.includes('--stock');
    await check(context, expectIssuer);
    assert.throws(() => context.context.setCert(Buffer.from('invalid certificate')));
    await check(context, expectIssuer);
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
