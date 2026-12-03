'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (file) => fs.readFileSync(path.join(dir, file));
const server = tls.createServer({ key: read('server-key.pem'), cert: read('server.pem') }, (socket) => socket.end());
server.listen(0, '127.0.0.1', () => {
  const socket = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: 'localhost', ca: read('ca.pem') });
  socket.on('secureConnect', () => {
    const fields = ['subject', 'issuer', 'subjectaltname', 'infoAccess', 'ca', 'modulus', 'exponent', 'pubkey', 'bits', 'asn1Curve', 'nistCurve', 'valid_from', 'valid_to', 'fingerprint', 'fingerprint256', 'fingerprint512', 'ext_key_usage', 'serialNumber', 'raw'];
    const pick = (cert) => Object.fromEntries(fields.map((field) => [field, cert[field]]));
    const detailed = socket.getPeerCertificate(true);
    console.log(JSON.stringify([socket.authorized, pick(socket.getPeerCertificate()),
                                pick(detailed), pick(detailed.issuerCertificate)]));
    socket.end();
    server.close();
  });
  socket.on('error', (error) => { console.error(error); server.close(); process.exitCode = 1; });
});
