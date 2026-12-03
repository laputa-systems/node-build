'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const { spawn } = require('child_process');
const cert = fs.readFileSync(path.join(__dirname, 'rsa-wide-exponent-tls-cert.pem'));
const key = fs.readFileSync(path.join(__dirname, 'rsa-wide-exponent-tls-key.pem'));
if (process.argv[2] === 'server') {
  const server = tls.createServer({ key, cert }, (socket) => { process.stderr.write('SERVER_SECURE\n'); socket.end('ok'); });
  server.on('tlsClientError', (error) => process.stderr.write(`SERVER_ERROR ${error.code || '-'} ${error.message}\n`));
  server.listen(0, '127.0.0.1', () => console.log(server.address().port));
} else {
  const x509 = new crypto.X509Certificate(cert);
  const publicKey = x509.publicKey;
  if (publicKey.asymmetricKeyDetails.publicExponent !== 4294967297n || !x509.verify(publicKey)) {
    throw new Error('certificate verification or public exponent mismatch');
  }
  const tampered = Buffer.from(x509.raw);
  tampered[tampered.length - 1] ^= 1;
  if (new crypto.X509Certificate(tampered).verify(publicKey)) throw new Error('invalid signature accepted');
  const child = spawn(process.env.TLS_SERVER_NODE, [__filename, 'server'], { stdio: ['ignore', 'pipe', 'pipe'] });
  child.stderr.pipe(process.stderr);
  const timer = setTimeout(() => { child.kill(); console.error('TIMEOUT'); process.exitCode = 1; }, 15000);
  child.once('error', (error) => { clearTimeout(timer); throw error; });
  child.stdout.once('data', (port) => {
    const socket = tls.connect({ host:'127.0.0.1', port:Number(port.toString()), servername:'localhost', ca:cert,
      rejectUnauthorized: process.env.TLS_INSECURE !== '1' });
    socket.on('data', () => {});
    socket.once('secureConnect', () => { console.log(`CLIENT_ACCEPT ${socket.authorized}`); socket.end(); });
    socket.once('error', (error) => console.log(`CLIENT_REJECT ${error.code || '-'} ${error.message}`));
    socket.once('close', () => { clearTimeout(timer); child.kill(); });
  });
}
