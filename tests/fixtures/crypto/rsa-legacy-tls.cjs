'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const { spawn } = require('child_process');
const cert = fs.readFileSync(path.join(__dirname, 'rsa-legacy-cert.pem'));
const der = fs.readFileSync(path.join(__dirname, 'rsa-legacy-1024.pkcs8.der'));
const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }).export({format:'pem',type:'pkcs8'});
if (process.argv[2] === 'server') {
  const server = tls.createServer({ key, cert, ciphers: 'DEFAULT:@SECLEVEL=0' }, (socket) => socket.end());
  server.on('tlsClientError', () => {});
  server.listen(0, '127.0.0.1', () => console.log(server.address().port));
} else {
  const x509 = new crypto.X509Certificate(cert);
  assert.strictEqual(x509.publicKey.asymmetricKeyDetails.modulusLength, 1024);
  assert(x509.verify(x509.publicKey));
  const child = spawn(process.env.NODE_REFERENCE, [__filename, 'server'], { stdio: ['ignore', 'pipe', 'inherit'] });
  const timer = setTimeout(() => { child.kill(); throw new Error('TLS fixture timed out'); }, 15000);
  child.once('error', (error) => { clearTimeout(timer); throw error; });
  child.stdout.once('data', (port) => {
    const socket = tls.connect({ host: '127.0.0.1', port: Number(port.toString()), servername: 'localhost', ca: cert });
    socket.once('secureConnect', () => { child.kill(); clearTimeout(timer); throw new Error('weak peer key was accepted'); });
    socket.once('error', (error) => {
      clearTimeout(timer); child.kill();
      assert.match(error.message, /BadSignature|certificate key too weak/);
      console.log('legacy TLS key rejected');
    });
  });
}
