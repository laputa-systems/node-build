'use strict';

const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const keys = process.argv[2];
const positiveOnly = process.argv[3] === 'positive';
const positiveLabels = new Set(['good.allowed.test', 'intermediate:good.allowed.test', 'partial-wildcard', 'client:partial', 'client:good', 'client:nocn-dns', 'client:nocn-nondns', 'client:nondns', 'server:nondns', 'self-trusted', 'crl-clear']);
const read = (name) => fs.readFileSync(path.join(keys, `${name}.pem`));
const v1 = { key: read('agent10-key'), cert: read('agent10-cert') };
const ec = { key: read('ec10-key'), cert: read('ec10-cert') };
const ca2 = read('ca2-cert');
const ca5 = read('ca5-cert');
const v1Leaf = v1.cert.toString().split('-----END CERTIFICATE-----')[0] + '-----END CERTIFICATE-----';

function corruptSignature(chain) {
  return chain.toString().replace(/-----BEGIN CERTIFICATE-----\s*([\s\S]*?)-----END CERTIFICATE-----/, (_, body) => {
    const der = Buffer.from(body.replace(/\s/g, ''), 'base64');
    der[der.length - 1] ^= 1;
    return `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----`;
  });
}

async function check(role, version, trust, validSignature) {
  if (positiveOnly && (trust !== true || !validSignature)) return null;
  return new Promise((resolve, reject) => {
    const identity = { ...v1, cert: validSignature ? v1.cert : corruptSignature(v1.cert) };
    const serverOptions = role === 'server' ? identity : { ...ec, ca: trust ? ca2 : ca5, requestCert: true, rejectUnauthorized: true };
    Object.assign(serverOptions, { minVersion: version, maxVersion: version });
    const server = tls.createServer(serverOptions);
    let finished = false;
    let client;
    function finish(accepted) {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      client?.destroy();
      server.close(() => resolve({ role, version, trust, validSignature, accepted }));
    }
    const timer = setTimeout(() => { server.close(); reject(new Error('TLS handshake timed out')); }, 5000);
    server.on('error', reject);
    server.on('secureConnection', socket => {
      if (role === 'client') finish(socket.authorized);
      socket.end();
    });
    server.on('tlsClientError', () => finish(false));
    server.listen(0, '127.0.0.1', () => {
      const options = { host: '127.0.0.1', port: server.address().port, minVersion: version, maxVersion: version,
                        rejectUnauthorized: true, checkServerIdentity: () => undefined,
                        ca: role === 'server' ? (trust === 'leaf' ? v1Leaf : trust ? ca2 : ca5) : ca5 };
      if (role === 'client') Object.assign(options, identity);
      client = tls.connect(options);
      client.on('secureConnect', () => { if (role === 'server') finish(client.authorized); });
      client.on('error', () => { if (role === 'server') finish(false); });
    });
  });
}


async function checkServer(label, directory, name, options) {
  if (positiveOnly && !positiveLabels.has(label)) return null;
  const load = (file) => fs.readFileSync(path.join(__dirname, directory, file));
  return new Promise((resolve, reject) => {
    let client;
    let finished = false;
    const server = tls.createServer({ key: load(`${name === 'server-full' ? 'server' : name}-key.pem`), cert: load(`${name}.pem`) });
    const timer = setTimeout(() => { server.close(); reject(new Error('TLS handshake timed out')); }, 5000);
    const finish = (accepted) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      client?.destroy();
      server.close(() => resolve({ label, accepted }));
    };
    server.on('error', reject);
    server.on('tlsClientError', () => {});
    server.listen(0, '127.0.0.1', () => {
      client = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: options.servername,
                             ca: load('root.pem'), crl: options.crl ? load('revoked.pem') : undefined,
                             rejectUnauthorized: true });
      client.on('secureConnect', () => finish(client.authorized));
      client.on('error', () => finish(false));
    });
  });
}


async function checkClient(label, directory, name) {
  if (positiveOnly && !positiveLabels.has(label)) return null;
  const load = (file) => fs.readFileSync(path.join(__dirname, directory, file));
  return new Promise((resolve, reject) => {
    let client;
    let finished = false;
    const server = tls.createServer({ ...ec, ca: load('root.pem'), requestCert: true, rejectUnauthorized: true });
    const timer = setTimeout(() => { server.close(); reject(new Error('TLS handshake timed out')); }, 5000);
    const finish = (accepted) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      client?.destroy();
      server.close(() => resolve({ label, accepted }));
    };
    server.on('error', reject);
    server.on('secureConnection', (socket) => { finish(socket.authorized); socket.destroy(); });
    server.on('tlsClientError', () => finish(false));
    server.listen(0, '127.0.0.1', () => {
      client = tls.connect({ host: '127.0.0.1', port: server.address().port, ca: ca5,
                             key: load(`${name}-key.pem`), cert: load(`${name}.pem`),
                             checkServerIdentity: () => undefined, rejectUnauthorized: true });
      client.on('error', () => {});
    });
  });
}

(async () => {
  const results = [];
  for (const role of ['server', 'client']) {
    for (const version of ['TLSv1.2', 'TLSv1.3']) {
      for (const [trust, valid] of [[true, true], [false, true], [true, false]]) {
        results.push(await check(role, version, trust, valid));
      }
    }
  }
  results.push(await check('server', 'TLSv1.3', 'leaf', true));
  for (const name of ['good.allowed.test', 'fail.blocked.allowed.test', 'other.test']) {
    results.push(await checkServer(name, 'v1-constraints', name, { servername: name }));
    results.push(await checkServer(`intermediate:${name}`, 'v1-intermediate', name, { servername: name }));
  }
  results.push(await checkServer('partial-wildcard', 'v1-constraints', 'partial', { servername: 'barfoo.allowed.test' }));
  results.push(await checkServer('partial-excluded', 'v1-constraints', 'excluded', { servername: 'goodfoo.blocked.allowed.test' }));
  results.push(await checkServer('partial-outside', 'v1-constraints', 'outside', { servername: 'goodfoo.other.test' }));
  results.push(await checkServer('partial-malformed', 'v1-constraints', 'malformed', { servername: 'foobar.allowed.test' }));
  results.push(await checkServer('partial-exact-excluded', 'v1-wildcard', 'exact', { servername: 'goodfoo.allowed.test' }));
  results.push(await checkServer('partial-exact-permitted', 'v1-wildcard-permit', 'exact', { servername: 'goodfoo.allowed.test' }));
  results.push(await checkServer('multiple-wild', 'v1-constraints', 'multiple-wild', { servername: 'goodfoo.allowed.test' }));
  results.push(await checkServer('multiple-cn', 'v1-constraints', 'multiple', { servername: 'good.allowed.test' }));
  results.push(await checkClient('client:partial', 'v1-constraints', 'partial'));
  results.push(await checkClient('client:partial-exact-excluded', 'v1-wildcard', 'exact'));
  results.push(await checkClient('client:partial-exact-permitted', 'v1-wildcard-permit', 'exact'));
  results.push(await checkClient('client:multiple-wild', 'v1-constraints', 'multiple-wild'));
  results.push(await checkClient('client:partial-excluded', 'v1-constraints', 'excluded'));
  results.push(await checkClient('client:multiple-cn', 'v1-constraints', 'multiple'));
  results.push(await checkClient('client:good', 'v1-constraints', 'good.allowed.test'));
  results.push(await checkClient('client:excluded', 'v1-constraints', 'fail.blocked.allowed.test'));
  results.push(await checkClient('client:other', 'v1-constraints', 'other.test'));
  results.push(await checkClient('client:nocn-dns', 'v1-constraints', 'nocn'));
  results.push(await checkClient('client:nocn-nondns', 'v1-nondns', 'nocn'));
  results.push(await checkClient('client:nondns', 'v1-nondns', 'localhost'));
  results.push(await checkServer('server:nondns', 'v1-nondns', 'localhost', { servername: 'localhost' }));
  results.push(await checkServer('v1-intermediate', 'v1-issuer', 'server', { servername: 'localhost' }));
  results.push(await checkServer('self-trusted', 'v1-self', 'server', { servername: 'localhost' }));
  results.push(await checkServer('expired', 'v1-crl', 'expired', { servername: 'localhost' }));
  results.push(await checkServer('crl-clear', 'v1-crl', 'server-full', { servername: 'localhost' }));
  results.push(await checkServer('crl-revoked', 'v1-crl', 'server-full', { servername: 'localhost', crl: true }));
  console.log(JSON.stringify(results.filter(Boolean)));
})().catch(error => { console.error(error); process.exitCode = 1; });
