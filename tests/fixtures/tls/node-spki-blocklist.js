'use strict';
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const keys = process.argv[2];
const read = name => fs.readFileSync(path.join(keys, name));
const ca = read('ca1-cert.pem');
const blocked = { key: read('blocked-ca-key.pem'), cert: read('blocked-ca-cert.pem') };
const allowed = { key: read('agent1-key.pem'), cert: read('agent1-cert.pem') };
const timeout = setTimeout(() => { throw new Error('TLS fixture timed out'); }, 15000);

async function check(role, strict, trusted, identity = blocked) {
  const server = tls.createServer({ ...(role === 'server' ? blocked : allowed), ca: trusted ? ca : [],
    requestCert: role === 'client', rejectUnauthorized: strict });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  let client;
  const result = new Promise((resolve, reject) => {
    if (role === 'client') {
      server.once('secureConnection', socket => {
        if (strict && !socket.authorized) reject(new Error('strict server exposed an unauthorized connection'));
        resolve({ authorized: socket.authorized, code: socket.authorizationError || null });
        socket.destroy();
      });
      server.once('tlsClientError', (error, socket) => {
        resolve({ authorized: socket.authorized, code: socket.authorizationError || error.code });
      });
    }
    client = tls.connect({ port: server.address().port, host: '127.0.0.1',
      ca: role === 'server' && !trusted ? [] : ca, checkServerIdentity() {}, rejectUnauthorized: role === 'server' && strict,
      ...(role === 'client' ? (identity || {}) : {}) });
    client.on('secureConnect', () => {
      if (role === 'server') resolve({ authorized: client.authorized, code: client.authorizationError || null });
    });
    client.on('error', error => {
      if (role === 'server') resolve({ authorized: false, code: error.code });
    });
  });
  const value = await result;
  client.destroy();
  server.close();
  return value;
}

(async () => {
  const results = [];
  for (const role of ['server', 'client']) {
    for (const strict of [false, true]) {
      for (const trusted of [true, false]) {
        results.push([role, strict, trusted, await check(role, strict, trusted)]);
      }
    }
  }
  results.push(['guard-trusted', await check('client', true, true, allowed)]);
  results.push(['guard-untrusted', await check('client', true, false, allowed)]);
  results.push(['guard-missing', await check('client', true, false, null)]);
  clearTimeout(timeout);
  console.log(JSON.stringify(results));
})().catch(error => { clearTimeout(timeout); console.error(error); process.exitCode = 1; });
