'use strict';
const tls = require('node:tls');
const fs = require('node:fs');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const { X509Certificate } = require('node:crypto');
const path = require('node:path');
const read = (name) => fs.readFileSync(path.join(__dirname, name));
const groups = [
  ['ec', read('server.pem'), read('server-key.pem'), read('ca.pem'), read('rogue-ca.pem'),
   read('rogue-server.pem'), read('rogue-server-key.pem'), read('rogue-ca.pem')],
  ['rsa', read('crl/good.pem'), read('crl/good-key.pem'), read('crl/ca.pem'), read('rogue-ca.pem'),
   read('crl/revoked.pem'), read('crl/revoked-key.pem'), read('crl/ca.pem')],
];
const fingerprint = (pem) => new X509Certificate(pem).fingerprint256;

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
    const child = spawn(process.argv[2], ['s_client', '-showcerts', '-connect', `127.0.0.1:${port}`,
                                          '-servername', 'localhost'], { stdio: ['pipe', 'pipe', 'ignore'] });
    let output = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { output += chunk; });
    child.stdin.end();
    await once(child, 'close');
    const certificates = [...output.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)]
      .map((match) => fingerprint(match[0]));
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
