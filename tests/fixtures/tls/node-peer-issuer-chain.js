'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const dir = process.argv[2];
const read = name => fs.readFileSync(path.join(dir, name));
const [leaf, intermediate] = read('chain.pem').toString().match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
const root = read('ca.pem');
const key = read('chain-key.pem');
const wrongKeyIdDer = Buffer.from(new X509Certificate(intermediate).raw);
const keyId = Buffer.from('8f7ece70f9d2fd75719165c6672eb0a72acb5734', 'hex');
const keyIdOffset = wrongKeyIdDer.indexOf(keyId);
if (keyIdOffset < 0) throw new Error('intermediate key identifier missing');
wrongKeyIdDer[keyIdOffset] ^= 1;
const pem = der => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
const wrongKeyId = pem(wrongKeyIdDer);
const wrongUsageDer = Buffer.from(new X509Certificate(intermediate).raw);
const keyUsage = Buffer.from('03020106', 'hex');
const usageOffset = wrongUsageDer.indexOf(keyUsage);
if (usageOffset < 0) throw new Error('intermediate key usage missing');
wrongUsageDer[usageOffset + 2] = 0;
wrongUsageDer[usageOffset + 3] = 0x80;
const wrongUsage = pem(wrongUsageDer);
const noAuthorityDer = Buffer.from(new X509Certificate(leaf).raw);
const authorityOid = Buffer.from('0603551d23', 'hex');
const authorityOffset = noAuthorityDer.indexOf(authorityOid);
if (authorityOffset < 0) throw new Error('leaf authority identifier missing');
noAuthorityDer[authorityOffset + authorityOid.length - 1] = 0x7f;
const noAuthority = pem(noAuthorityDer);
function expiredIntermediate(year) {
  const der = Buffer.from(new X509Certificate(intermediate).raw);
  const date = Buffer.from('22950101000000Z');
  const offset = der.indexOf(date);
  if (offset < 0) throw new Error('intermediate expiration missing');
  der.write(`${year}0101000000Z`, offset, 'ascii');
  return pem(der);
}
const expiredEarlier = expiredIntermediate(2010);
const expiredLater = expiredIntermediate(2011);
const good = { cert: read('good.pem'), key: read('good-key.pem') };
const cases = [
  ['peer-and-root', leaf + '\n' + intermediate, [root]],
  ['strict', leaf + '\n' + intermediate, [root]],
  ['all-from-store', leaf, [intermediate, root]],
  ['partial', leaf, [intermediate]],
  ['wrong-key-id', leaf, [wrongKeyId, root]],
  ['wrong-key-usage', leaf, [wrongUsage, root]],
  ['peer-wrong-usage', leaf + '\n' + wrongUsage, [root]],
  ['no-authority-key-id', noAuthority, [wrongKeyId, root]],
  ['matching-key-id', leaf, [wrongKeyId, intermediate, root]],
  ['validity-valid', leaf, [expiredEarlier, intermediate, root]],
  ['validity-expired', leaf, [expiredEarlier, expiredLater, root]],
  ['unknown', leaf, []],
  ['direct', leaf, [leaf]],
  ['self-signed', read('direct.pem'), [], read('direct-key.pem')],
  ['add-root-after-handshake', leaf, [intermediate]],
];
async function run(mode, [label, cert, ca, identityKey = key]) {
  const verifyingClient = mode === 'server';
  let server;
  server = tls.createServer(verifyingClient ? { cert, key: identityKey } :
    { ...good, ca, requestCert: true, rejectUnauthorized: label === 'strict' }, socket => {
      if (!verifyingClient) {
        if (label === 'add-root-after-handshake') server._sharedCreds.context.addCACert(root);
        print(label, mode, socket);
      }
      socket.end();
    });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const context = verifyingClient ? tls.createSecureContext({ ca }) : undefined;
  const client = tls.connect({ host: '127.0.0.1', port: server.address().port,
    servername: 'localhost', rejectUnauthorized: verifyingClient && label === 'strict',
    ...(verifyingClient ? { secureContext: context } : { cert, key: identityKey }) });
  await once(client, 'secureConnect');
  if (verifyingClient) {
    if (label === 'add-root-after-handshake') context.context.addCACert(root);
    print(label, mode, client);
  }
  client.resume();
  await once(client, 'end');
  await new Promise(resolve => server.close(resolve));
}
function print(label, mode, socket) {
  if (label === 'strict' && !socket.authorized) throw new Error('peer was not authorized');
  const simple = socket.getPeerCertificate();
  const cert = socket.getPeerCertificate(true);
  const names = [];
  let current = cert;
  for (let i = 0; current && i < 10; i++) {
    names.push(current.subject.CN);
    if (label.startsWith('validity') && current.subject.CN === 'CRL Test Intermediate') names.push(current.valid_to);
    if (current.issuerCertificate === current) { names.push('self'); break; }
    current = current.issuerCertificate;
  }
  console.log(JSON.stringify([label, mode, !!simple.issuerCertificate, names]));
}
(async () => { for (const mode of ['server', 'client']) for (const item of cases) await run(mode, item); })().catch(error => { console.error(error); process.exitCode = 1; });
