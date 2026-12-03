'use strict';
const tls = require('node:tls');
const fs = require('node:fs');
const path = require('node:path');
const fixtures = process.argv[2];
const load = (name) => fs.readFileSync(path.join(fixtures, name));
const ca = load('ca.pem');
async function raw(scenario) {
  return new Promise((resolve, reject) => {
    const result = { scenario, verify: null, data: '', ended: false };
    const server = tls.createServer({ key: load('server-key.pem'), cert: load('server.pem') });
    let client;
    const timer = setTimeout(() => { client?.destroy(); server.close(); reject(new Error(`timeout ${scenario}`)); }, 4000);
    server.on('error', reject);
    server.on('secureConnection', (socket) => {
      socket.on('data', (data) => { result.data += data; });
      socket.on('end', () => { result.ended = true; socket.end(); clearTimeout(timer); server.close(() => resolve(result)); });
    });
    server.listen(0, '127.0.0.1', () => {
      const options = scenario === 'trusted' ? { ca } : scenario === 'context-trusted' ? { secureContext: tls.createSecureContext({ ca }) } :
        scenario === 'context-precedence' ? { secureContext: tls.createSecureContext(), ca } : {};
      client = new tls.TLSSocket(null, options);
      client.on('error', reject);
      client.on('secure', () => { result.verify = client.ssl.verifyError()?.code ?? null; });
      client.connect(server.address().port, '127.0.0.1').on('connect', () => client.end('hello'));
    });
  });
}
async function strict(trusted, eager = false) {
  return new Promise((resolve, reject) => {
    const server = tls.createServer({ key: load('server-key.pem'), cert: load('server.pem') });
    let client;
    const timer = setTimeout(() => { client?.destroy(); server.close(); reject(new Error('strict timeout')); }, 4000);
    server.on('error', reject);
    server.on('tlsClientError', () => {});
    server.on('secureConnection', (socket) => { socket.resume(); socket.on('end', () => socket.end()); });
    server.listen(0, '127.0.0.1', () => {
      client = tls.connect({ port: server.address().port, host: '127.0.0.1', ...(trusted ? { ca, checkServerIdentity: () => undefined } : {}) });
      const done = (error) => { clearTimeout(timer); client.destroy(); server.close(() => resolve(error)); };
      client.on('error', (error) => done(error.code));
      client.on('secureConnect', () => done(null));
      if (eager) client.end('hello');
    });
  });
}
(async () => {
  const results = [];
  for (const scenario of ['untrusted', 'trusted', 'context-trusted', 'context-precedence']) results.push(await raw(scenario));
  console.log(JSON.stringify({ raw: results, strictUntrusted: await strict(false), strictTrusted: await strict(true), strictEagerTrusted: await strict(true, true), strictEagerUntrusted: await strict(false, true) }));
})().catch((error) => { console.error(error); process.exitCode = 1; });
