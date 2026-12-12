'use strict';
const tls = require('node:tls');
const fs = require('node:fs');
const net = require('node:net');
const { once } = require('node:events');
const { X509Certificate, randomBytes } = require('node:crypto');
const path = require('node:path');
const read = (name) => fs.readFileSync(path.join(__dirname, name));
const groups = [
  ['ec', read('server.pem'), read('server-key.pem'), read('ca.pem'), read('rogue-ca.pem'),
   read('rogue-server.pem'), read('rogue-server-key.pem'), read('rogue-ca.pem')],
  ['rsa', read('crl/good.pem'), read('crl/good-key.pem'), read('crl/ca.pem'), read('rogue-ca.pem'),
   read('crl/revoked.pem'), read('crl/revoked-key.pem'), read('crl/ca.pem')],
];
const fingerprint = (certificate) => new X509Certificate(certificate).fingerprint256;
const u16 = (value) => Buffer.from([value >> 8, value & 0xff]);
const vector16 = (body) => Buffer.concat([u16(body.length), body]);
const extension = (type, body) => Buffer.concat([u16(type), vector16(body)]);

function tls12ClientHello(servername) {
  const extensions = Buffer.concat([
    extension(0x0000, vector16(Buffer.concat([Buffer.from([0]), vector16(Buffer.from(servername))]))),
    extension(0x000a, vector16(Buffer.from([0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]))),
    extension(0x000b, Buffer.from([1, 0])),
    extension(0x000d, vector16(Buffer.from([4, 3, 5, 3, 8, 4, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1]))),
    extension(0x0017, Buffer.alloc(0)),
    extension(0xff01, Buffer.from([0])),
  ]);
  const suites = Buffer.from([0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8]);
  const body = Buffer.concat([Buffer.from([3, 3]), randomBytes(32), Buffer.from([0]), vector16(suites),
                              Buffer.from([1, 0]), vector16(extensions)]);
  const handshake = Buffer.concat([Buffer.from([1, body.length >> 16, (body.length >> 8) & 0xff, body.length & 0xff]),
                                   body]);
  return Buffer.concat([Buffer.from([0x16, 3, 1]), u16(handshake.length), handshake]);
}

function wireChain(port, servername) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write(tls12ClientHello(servername)));
    let records = Buffer.alloc(0);
    let handshake = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      records = Buffer.concat([records, chunk]);
      while (records.length >= 5 && records.length >= 5 + records.readUInt16BE(3)) {
        const length = records.readUInt16BE(3);
        if (records[0] !== 0x16) {
          socket.destroy();
          reject(new Error(`server sent TLS record type ${records[0]} before its certificates`));
          return;
        }
        handshake = Buffer.concat([handshake, records.subarray(5, 5 + length)]);
        records = records.subarray(5 + length);
        while (handshake.length >= 4 && handshake.length >= 4 + handshake.readUIntBE(1, 3)) {
          const message = handshake.subarray(4, 4 + handshake.readUIntBE(1, 3));
          if (handshake[0] === 11) {
            socket.destroy();
            const certificates = [];
            for (let offset = 3; offset < message.length; offset += 3 + message.readUIntBE(offset, 3)) {
              certificates.push(message.subarray(offset + 3, offset + 3 + message.readUIntBE(offset, 3)));
            }
            resolve(certificates);
            return;
          }
          handshake = handshake.subarray(4 + message.length);
        }
      }
    });
    socket.on('error', reject);
    socket.on('close', () => reject(new Error('server closed before sending its certificates')));
  });
}

async function run([name, leaf, key, issuer, other, nextLeaf, nextKey, nextIssuer], replacement) {
  const context = tls.createSecureContext({ cert: Buffer.concat([leaf, issuer]), key });
  const selectedLeaf = replacement === 'newleaf' ? nextLeaf : leaf;
  context.context.setCert(replacement === 'other' ? Buffer.concat([leaf, other]) : selectedLeaf);
  if (replacement === 'newleaf') context.context.setKey(nextKey);
  const server = tls.createServer({ key, cert: leaf, SNICallback: (_name, select) => select(null, context) },
                                  (socket) => socket.end());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  const verify = (ca) => new Promise((resolve) => {
    const client = tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca }, () => {
      client.destroy();
      resolve('ok');
    });
    client.on('error', (error) => resolve(error.code));
  });
  try {
    const certificates = (await wireChain(port, 'localhost')).map(fingerprint);
    const labels = certificates.map((cert) => cert === fingerprint(selectedLeaf) ? 'leaf' :
      cert === fingerprint(issuer) ? 'issuer' : cert === fingerprint(other) ? 'other' : 'unknown');
    const goodCa = replacement === 'newleaf' ? nextIssuer : issuer;
    const badCa = replacement === 'newleaf' && name === 'ec' ? issuer : other;
    return [name, replacement, labels, await verify(goodCa), await verify(badCa)];
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  const results = [];
  for (const group of groups) {
    for (const replacement of ['leaf', 'other', 'newleaf']) results.push(await run(group, replacement));
  }
  console.log(JSON.stringify(results));
})().catch((error) => { console.error(error); process.exitCode = 1; });
