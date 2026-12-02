'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const { spawn } = require('node:child_process');
const [dir, reference] = process.argv.slice(2);
const read = (name) => fs.readFileSync(path.join(dir, name));
const response = Buffer.from('test ocsp response');
async function check(version, request, provide) {
  let calls = 0;
  const server = tls.createServer({key: read('server-key.pem'), cert: read('server.pem'), minVersion: version, maxVersion: version}, (socket) => socket.end('ok'));
  server.on('tlsClientError', (err) => { throw err; });
  server.on('OCSPRequest', (cert, issuer, cb) => {
    calls++;
    assert.ok(Buffer.isBuffer(cert));
    setImmediate(() => cb(null, provide ? Buffer.concat([response, Buffer.from(String(calls))]) : null));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  for (let i = 1; i <= (provide ? 2 : 1); i++) {
  const script = `const tls = require('tls'), assert = require('assert/strict'), fs = require('fs');
    const socket = tls.connect({host:'127.0.0.1',port:${server.address().port},servername:'localhost',ca:fs.readFileSync(${JSON.stringify(path.join(dir, 'ca.pem'))}),rejectUnauthorized:true,requestOCSP:${request},minVersion:'${version}',maxVersion:'${version}'});
    let seen = false; socket.on('OCSPResponse', value => { seen = true; assert.deepEqual(value, ${provide ? "Buffer.from('test ocsp response" + i + "')" : 'null'}); });
    socket.on('secureConnect', () => { assert.equal(seen, ${request}); });
    socket.on('data', () => {}); socket.on('error', e => { throw e; });
    socket.on('close', () => { assert.equal(seen, ${request}); });`;
  await new Promise((resolve, reject) => {
    const child = spawn(reference, ['-e', script], {stdio: 'inherit'});
    child.on('exit', (code) => code === 0 ? resolve() : reject(new Error(`client exit ${code}`)));
    child.on('error', reject);
  });
  }
  assert.equal(calls, request ? (provide ? 2 : 1) : 0);
  await new Promise((resolve) => server.close(resolve));
}
(async () => { for (const version of ['TLSv1.2', 'TLSv1.3']) for (const [request, provide] of [[false, false], [true, false], [true, true]]) await check(version, request, provide); })().catch((err) => { console.error(err); process.exitCode = 1; });
