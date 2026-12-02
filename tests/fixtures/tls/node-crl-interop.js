'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const [role, dir, mode, version, verdict, certName, crlNames, portArg] = process.argv.slice(2);
const read = (name) => fs.readFileSync(path.join(dir, name));
const crl = crlNames.split(',').filter(Boolean).map(read);
const strict = verdict === 'strict';
const options = {minVersion: version, maxVersion: version};
if (role === 'server') {
  const server = tls.createServer({
    ...options, cert: read((mode === 'server-verifies' ? 'good' : certName) + '.pem'),
    key: read((mode === 'server-verifies' ? 'good' : certName) + '-key.pem'),
    ca: read(mode === 'server-verifies' && certName.startsWith('direct') ? certName + '.pem' : 'ca.pem'),
    crl: mode === 'server-verifies' ? crl : undefined,
    requestCert: mode === 'server-verifies', rejectUnauthorized: strict,
  }, (socket) => {
    if (mode === 'server-verifies')
      console.log('RESULT ' + JSON.stringify({authorized: socket.authorized, error: socket.authorizationError}));
    socket.end('ok');
  });
  server.on('tlsClientError', (err) => {
    if (mode === 'server-verifies') console.log('RESULT ' + JSON.stringify({rejected: true, error: err.code}));
  });
  server.listen(0, '127.0.0.1', () => console.log('PORT ' + server.address().port));
  server.on('connection', (socket) => socket.on('close', () => server.close()));
} else {
  const client = tls.connect({
    ...options, host: '127.0.0.1', port: Number(portArg), servername: process.env.NODE_CRL_HOST || 'localhost', ca: read(mode === 'client-verifies' && certName.startsWith('direct') ? certName + '.pem' : 'ca.pem'),
    crl: mode === 'client-verifies' ? crl : undefined, rejectUnauthorized: mode === 'client-verifies' ? strict : true,
    cert: mode === 'server-verifies' ? read(certName + '.pem') : undefined,
    key: mode === 'server-verifies' ? read(certName + '-key.pem') : undefined,
  });
  let result = false;
  client.on('secureConnect', () => {
    if (mode === 'client-verifies') {
      result = true;
      console.log('RESULT ' + JSON.stringify({authorized: client.authorized, error: client.authorizationError}));
    }
    client.resume();
  });
  client.on('error', (err) => {
    if (mode === 'client-verifies' && !result) console.log('RESULT ' + JSON.stringify({rejected: true, error: err.code}));
  });
  client.on('close', () => client.destroy());
}
