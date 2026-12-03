'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const [dir, mode, name, ...crlPaths] = process.argv.slice(2);
const read = (name) => fs.readFileSync(path.join(dir, name));
const verifyServer = mode.startsWith('server');
const ca = mode.endsWith('-default-ca') ? undefined :
  name.startsWith('direct') ? read(name + '.pem') : read('ca.pem');
const record = mode.endsWith('-record');
const requireClient = mode === 'client-required';
const crl = crlPaths.map((name) => fs.readFileSync(name));
const version = process.env.NODE_CRL_TLS_VERSION;
const snapshot = process.env.NODE_CRL_SNAPSHOT_REPLACEMENT;
const serverOptions = {
  minVersion: version, maxVersion: version,
  key: read((verifyServer ? name : 'good') + '-key.pem'),
  cert: read((verifyServer ? name : 'good') + '.pem'),
};
if (!verifyServer) Object.assign(serverOptions, {ca, crl, requestCert: true, rejectUnauthorized: requireClient});
const server = tls.createServer(serverOptions, (socket) => {
  if (!verifyServer) console.log(socket.authorizationError || 'ok');
  socket.end();
});
if (snapshot && !verifyServer) fs.copyFileSync(snapshot, process.env.SSL_CERT_FILE);
server.on('tlsClientError', () => { if (requireClient) console.log('rejected'); });
server.listen(0, '127.0.0.1', () => {
  const options = {host: '127.0.0.1', port: server.address().port,
                   servername: 'localhost', ca: verifyServer ? ca : read('ca.pem'), minVersion: version, maxVersion: version};
  if (verifyServer) {
    options.crl = crl; options.rejectUnauthorized = !record;
    if (snapshot) {
      options.secureContext = tls.createSecureContext(options);
      fs.copyFileSync(snapshot, process.env.SSL_CERT_FILE);
    }
  }
  else Object.assign(options, {cert: read(name + '.pem'), key: read(name + '-key.pem')});
  const client = tls.connect(options, () => {
    if (verifyServer) console.log(client.authorizationError || 'ok');
    client.end();
  });
  client.on('error', (error) => { if (verifyServer) console.log(error.code); });
  client.on('close', () => server.close());
});
