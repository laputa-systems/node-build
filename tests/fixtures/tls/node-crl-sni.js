'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { spawn } = require('node:child_process');
const [dir, clientRuntime, version] = process.argv.slice(2);
const read = (name) => fs.readFileSync(path.join(dir, name));
const names = ['open.local', 'blocked.local', 'open.local', 'blocked.local'];
const server = tls.createServer({
  key: read('good-key.pem'), cert: read('good.pem'), ca: read('ca.pem'),
  requestCert: true, rejectUnauthorized: false, minVersion: version, maxVersion: version,
  SNICallback(name, callback) {
    const crl = name === 'open.local' ? 'earlier.pem' : 'revoked-crl.pem';
    const context = tls.createSecureContext({ca: read('ca.pem'), crl: read(crl)});
    setImmediate(() => callback(null, context));
  },
}, (socket) => {
  socket.end(JSON.stringify({name: socket.servername, authorized: socket.authorized,
                             error: socket.authorizationError}));
});
server.on('tlsClientError', (error) => { throw error; });
server.listen(0, '127.0.0.1', async () => {
  try {
    for (const name of names) {
      const script = `const fs=require('fs'),tls=require('tls'),assert=require('assert/strict');
        const socket=tls.connect({host:'127.0.0.1',port:${server.address().port},servername:${JSON.stringify(name)},
          ca:fs.readFileSync(${JSON.stringify(path.join(dir, 'ca.pem'))}),
          cert:fs.readFileSync(${JSON.stringify(path.join(dir, 'revoked.pem'))}),
          key:fs.readFileSync(${JSON.stringify(path.join(dir, 'revoked-key.pem'))}),
          checkServerIdentity:()=>undefined,minVersion:${JSON.stringify(version)},maxVersion:${JSON.stringify(version)}});
        let text='';socket.on('data',chunk=>{text+=chunk});socket.on('error',error=>{throw error});
        socket.on('end',()=>{const result=JSON.parse(text);assert.equal(result.name,${JSON.stringify(name)});
          assert.equal(result.authorized,${name === 'open.local'});
          assert.equal(result.error,${name === 'open.local' ? 'null' : "'CERT_REVOKED'"});socket.end()});`;
      await new Promise((resolve, reject) => {
        const child = spawn(clientRuntime, ['-e', script], {stdio: 'inherit'});
        child.on('error', reject);
        child.on('exit', (code) => code === 0 ? resolve() : reject(new Error('client exit ' + code)));
      });
    }
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  } finally {
    server.close();
  }
});
