'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));

async function check({version, requestCert, identity, servername, trusted, alpn}) {
  let callbackName;
  const server = tls.createServer({key: read('server-key.pem'), cert: read('server.pem'),
    ca: read('client-ca.pem'), requestCert, rejectUnauthorized: false,
    ...(alpn ? {ALPNCallback(info) { callbackName = info.servername; return info.protocols[0]; }} : {}),
    minVersion: version, maxVersion: version});
  let serverState;
  server.on('secureConnection', (socket) => {
    serverState = {servername: socket.servername, authorized: socket.authorized,
                   error: socket.authorizationError};
    socket.end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    let clientState;
    await new Promise((resolve, reject) => {
      const client = tls.connect({host: '127.0.0.1', port: server.address().port,
        servername, ca: read(trusted ? 'ca.pem' : 'rogue-ca.pem'), rejectUnauthorized: false,
        ALPNProtocols: alpn ? ['h2'] : undefined,
        cert: identity && read(`${identity}.pem`), key: identity && read(`${identity}-key.pem`),
        minVersion: version, maxVersion: version}, () => {
        clientState = {servername: client.servername, authorized: client.authorized,
                       error: client.authorizationError};
        client.end();
      });
      client.on('error', reject);
      client.on('close', resolve);
    });
    assert.ok(serverState);
    return {server: serverState, client: clientState, ...(alpn ? {callbackName} : {})};
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function earlyClose() {
  const server = net.createServer((socket) => socket.destroy());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    return await new Promise((resolve) => {
      const client = tls.connect({host: '127.0.0.1', port: server.address().port,
                                  servername: 'localhost', rejectUnauthorized: false});
      let secure = false;
      client.on('secureConnect', () => { secure = true; });
      client.on('error', (error) => resolve({secure, code: error.code}));
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function earlyCloseServer() {
  const server = tls.createServer({key: read('server-key.pem'), cert: read('server.pem')});
  let secure = false;
  server.on('secureConnection', () => { secure = true; });
  const failure = new Promise((resolve) => server.on('tlsClientError', (error) => resolve(error.code)));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = net.connect(server.address().port, '127.0.0.1', () => client.end());
    const code = await failure;
    return {secure, code};
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  const before = [];
  for (const isServer of [false, true]) {
    const socket = new tls.TLSSocket(null, {isServer});
    before.push({servername: socket.servername, authorized: socket.authorized,
                 error: socket.authorizationError});
    socket.destroy();
  }
  const cases = [];
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    for (const values of [
      {requestCert: false, servername: 'localhost', trusted: true},
      {requestCert: false, servername: '', trusted: true},
      {requestCert: false, servername: 'localhost', trusted: true, alpn: true},
      {requestCert: false, servername: '', trusted: true, alpn: true},
      {requestCert: false, servername: 'localhost', trusted: false},
      {requestCert: true, servername: 'localhost', trusted: true},
      {requestCert: true, identity: 'client', servername: 'localhost', trusted: true},
      {requestCert: true, identity: 'rogue-client', servername: 'localhost', trusted: true},
    ]) cases.push(await check({version, ...values}));
  }
  console.log(JSON.stringify({before, cases, earlyClose: await earlyClose(),
                              earlyCloseServer: await earlyCloseServer()}));
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
