'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const stock = process.argv.includes('--stock');
const read = (name) => fs.readFileSync(path.join(__dirname, 'crl', `${name}.pem`));

async function check(role, test, strict) {
  const separate = (name) => fs.readFileSync(path.join(__dirname, 'partial-issuer', `${name}.pem`));
  const cert = test.sameKey ? separate('leaf') : read(test.cert);
  const key = test.sameKey ? separate('leaf-key') : read(`${test.cert}-key`);
  const issuer = test.sameKey ? separate(test.storeDenied ? 'denied' : 'allowed') : read('ca');
  const ca = test.directory ? undefined : test.untrusted ? fs.readFileSync(path.join(__dirname, 'rogue-ca.pem')) : test.storeIssuer ? [cert, issuer] : cert;
  const peerIssuer = test.sameKey ? separate(test.peerIntermediate ? 'intermediate' : test.peerDenied ? 'denied' : 'allowed') : test.unrelatedIssuer ? fs.readFileSync(path.join(__dirname, 'rogue-ca.pem')) : issuer;
  const configuredCa = test.manyRoots ? [...tls.rootCertificates.slice(0, 70), ...ca] : ca;
  const chain = test.peerIssuer ? Buffer.concat([cert, peerIssuer]) : cert;
  const crl = test.sameKey ? separate('clean-crl') : test.crl ? read(test.crl) : undefined;
  const trust = { ca: configuredCa, crl, allowPartialTrustChain: test.partial };
  const local = { key: read('good-key'), cert: read('good') };
  const server = tls.createServer({
    ...(role === 'server' ? { key, cert: chain } : { ...local, ...trust, requestCert: true, rejectUnauthorized: strict }),
  });
  if (role === 'client') server.addContext('localhost', tls.createSecureContext({ ...local, ...trust }));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let client;
  try {
    return await new Promise((resolve) => {
      const done = (accepted, reason) => resolve({ accepted, reason: reason || null });
      server.once('secureConnection', (socket) => {
        if (role === 'client') done(socket.authorized, socket.authorizationError);
        socket.end();
      });
      server.once('tlsClientError', (error) => {
        if (role === 'client') done(false, error.code);
      });
      client = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: 'localhost',
        rejectUnauthorized: role === 'server' ? strict : false,
        ...(role === 'server' ? trust : { key, cert: chain }) });
      client.once('secureConnect', () => {
        if (role === 'server') done(client.authorized, client.authorizationError);
      });
      client.once('error', (error) => { if (role === 'server') done(false, error.code); });
    });
  } finally {
    client?.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  const cases = [
    { name: 'peer issuer clean', cert: 'good', peerIssuer: true, crl: 'earlier', partial: true, accepted: true },
    { name: 'peer issuer revoked', cert: 'revoked', peerIssuer: true, crl: 'revoked-crl', partial: true, accepted: false, revoked: true },
    { name: 'store issuer clean', cert: 'good', storeIssuer: true, crl: 'earlier', partial: true, accepted: true },
    { name: 'store issuer revoked', cert: 'revoked', storeIssuer: true, crl: 'revoked-crl', partial: true, accepted: false, revoked: true },
    { name: 'configured issuer restricts CRL signing', cert: 'leaf', sameKey: true, storeIssuer: true, storeDenied: true, peerIssuer: true, partial: true, accepted: false },
    { name: 'configured issuer permits CRL signing', cert: 'leaf', sameKey: true, storeIssuer: true, peerIssuer: true, peerDenied: true, partial: true, accepted: true },
    { name: 'untrusted non-self-issued peer issuer', cert: 'leaf', sameKey: true, peerIssuer: true, peerIntermediate: true, partial: true, accepted: stock },
    { name: 'issuer after many roots', cert: 'good', storeIssuer: true, manyRoots: true, crl: 'earlier', partial: true, accepted: true },
    { name: 'issuer unavailable', cert: 'good', crl: 'earlier', partial: true, accepted: false },
    { name: 'unrelated issuer', cert: 'good', peerIssuer: true, unrelatedIssuer: true, crl: 'earlier', partial: true, accepted: false },
    { name: 'leaf not trusted', cert: 'good', peerIssuer: true, untrusted: true, crl: 'earlier', partial: true, accepted: false },
    { name: 'expired crl', cert: 'good', peerIssuer: true, crl: 'expired', partial: true, accepted: false },
    { name: 'future crl', cert: 'good', peerIssuer: true, crl: 'future', partial: true, accepted: false },
    { name: 'wrong signature', cert: 'good', peerIssuer: true, crl: 'bad-signature', partial: true, accepted: false },
    { name: 'unrelated crl', cert: 'good', peerIssuer: true, crl: 'direct-clean-crl', partial: true, accepted: false },
    { name: 'scoped crl', cert: 'good', peerIssuer: true, crl: 'scoped', partial: true, accepted: false },
    { name: 'partial disabled', cert: 'good', peerIssuer: true, crl: 'earlier', partial: false, accepted: false },
    { name: 'no crl', cert: 'good', partial: true, accepted: true },
  ];
  const selected = process.env.PARTIAL_CRL_DIRECTORY ? [{
    name: 'directory CRL', cert: process.env.PARTIAL_CRL_DIRECTORY, peerIssuer: true,
    directory: true, crl: 'direct-clean-crl', partial: true,
    accepted: process.env.PARTIAL_CRL_DIRECTORY === 'good',
    revoked: process.env.PARTIAL_CRL_DIRECTORY === 'revoked',
  }] : cases;
  for (const role of ['server', 'client']) for (const strict of [false, true]) for (const test of selected) {
    const actual = await check(role, test, strict);
    assert.equal(actual.accepted, test.accepted, `${role} ${strict} ${test.name}: ${JSON.stringify(actual)}`);
    if (test.revoked && !(role === 'client' && strict))
      assert.equal(actual.reason, 'CERT_REVOKED', `${role} ${strict} ${test.name}`);
  }
  console.log('partial direct CRLs passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
