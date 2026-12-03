'use strict';
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const [fixtures, directory, mode] = process.argv.slice(2);
const read = (name) => fs.readFileSync(path.join(fixtures, name));
const context = tls.createSecureContext({crl: read('earlier.pem')});
const verifyServer = mode === 'server';
const server = tls.createServer({
  key: read(verifyServer ? 'revoked-key.pem' : 'good-key.pem'),
  cert: read(verifyServer ? 'revoked.pem' : 'good.pem'),
  ...(verifyServer ? {} : {crl: read('earlier.pem'), requestCert: true, rejectUnauthorized: false}),
}, (socket) => {
  if (!verifyServer) console.log(socket.authorizationError || 'ok');
  socket.end();
});
server.listen(0, '127.0.0.1', async () => {
  const run = () => new Promise((resolve, reject) => {
    const client = tls.connect({host: '127.0.0.1', port: server.address().port,
      servername: 'localhost', rejectUnauthorized: false,
      ...(verifyServer ? {secureContext: context} : {ca: read('ca.pem'),
        cert: read('revoked.pem'), key: read('revoked-key.pem')})}, () => {
      if (verifyServer) console.log(client.authorizationError || 'ok');
      client.end();
    });
    client.on('error', reject);
    client.on('close', resolve);
  });
  await run();
  fs.copyFileSync(path.join(fixtures, 'earlier.pem'), path.join(directory, '6b8544ea.r0'));
  await run();
  fs.copyFileSync(path.join(fixtures, 'revoked-crl.pem'), path.join(directory, '6b8544ea.r0'));
  await run();
  fs.copyFileSync(path.join(fixtures, 'revoked-crl.pem'), path.join(directory, '6b8544ea.r1'));
  await run();
  server.close();
});
