'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const { spawn } = require('child_process');
const label = process.env.TLS_IDENTITY;
const prefix = label ? `rsa-tls-${label}` : 'rsa-wide-exponent-tls';
const cert = fs.readFileSync(path.join(__dirname, `${prefix}-cert.pem`));
const key = fs.readFileSync(path.join(__dirname, `${prefix}-key.pem`));
const ca = label === 'chain' ? fs.readFileSync(path.join(__dirname, 'rsa-wide-exponent-tls-ca.pem')) : cert;
const versionOptions = process.env.TLS_VERSION ? { minVersion: process.env.TLS_VERSION, maxVersion: process.env.TLS_VERSION } : {};
const signatureOptions = process.env.TLS_SIGALGS ? { sigalgs: process.env.TLS_SIGALGS } : {};
if (process.argv[2] === 'server') {
  const server = tls.createServer({ key, cert, ...versionOptions, ...signatureOptions }, (socket) => { process.stderr.write('SERVER_SECURE\n'); socket.end('ok'); });
  server.on('tlsClientError', (error) => process.stderr.write(`SERVER_ERROR ${error.code || '-'} ${error.message}\n`));
  server.listen(0, '127.0.0.1', () => console.log(server.address().port));
} else {
  if (process.env.TLS_SKIP_X509 !== '1') {
    const x509 = new crypto.X509Certificate(cert);
    const publicKey = x509.publicKey;
    if (publicKey.asymmetricKeyDetails.publicExponent <= 0xffffffffn || !x509.verify(publicKey)) {
      throw new Error('certificate verification or public exponent mismatch');
    }
    const tampered = Buffer.from(x509.raw);
    tampered[tampered.length - 1] ^= 1;
    if (new crypto.X509Certificate(tampered).verify(publicKey)) throw new Error('invalid signature accepted');
  }
  const child = spawn(process.env.TLS_SERVER_NODE, [__filename, 'server'], { stdio: ['ignore', 'pipe', 'pipe'] });
  child.stderr.pipe(process.stderr);
  const timer = setTimeout(() => { child.kill(); console.error('TIMEOUT'); process.exitCode = 1; }, 15000);
  child.once('error', (error) => { clearTimeout(timer); throw error; });
  child.stdout.once('data', (port) => {
    const socket = tls.connect({ host:'127.0.0.1', port:Number(port.toString()), servername:process.env.TLS_WRONG_HOST === '1' ? 'wrong.example' : 'localhost',
      ca:process.env.TLS_UNTRUSTED === '1' ? undefined : ca, ...versionOptions, ...signatureOptions,
      rejectUnauthorized: process.env.TLS_INSECURE !== '1' });
    socket.on('data', () => {});
    socket.once('secureConnect', () => { console.log(`CLIENT_ACCEPT ${socket.authorized}`); socket.end(); });
    socket.once('error', (error) => console.log(`CLIENT_REJECT ${error.code || '-'} ${error.message}`));
    socket.once('close', () => { clearTimeout(timer); child.kill(); });
  });
}
