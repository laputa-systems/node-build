'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
const key = read('server-key.pem');
const cert = read('server.pem');
const ca = read('ca.pem');
const retired = [
  { pfx: Buffer.from('invalid') },
  { pfx: [] },
  { dhparam: 'auto' },
  { dhparam: '' },
  { dhparam: Buffer.from('invalid') },
  { privateKeyIdentifier: 'key' },
  { privateKeyIdentifier: '' },
  { privateKeyEngine: 'engine' },
  { privateKeyEngine: '' },
  { privateKeyIdentifier: 'key', privateKeyEngine: 'engine' },
  { clientCertEngine: 'engine' },
  { clientCertEngine: '' },
];

async function run() {
  assert.throws(() => crypto.setEngine('dynamic'), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  assert.throws(() => crypto.parsePKCS12(Buffer.alloc(0)), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  assert.equal(crypto.createHash('sha256').update('abc').digest('hex'),
               'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  for (const option of retired) {
    assert.throws(() => tls.createSecureContext(option), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
    assert.throws(() => tls.createServer({ key, cert, ...option }), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
    assert.throws(() => tls.connect({ port: 1, ...option }), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  }
  for (const [name, other] of [['privateKeyEngine', 'privateKeyIdentifier'],
                               ['privateKeyIdentifier', 'privateKeyEngine']]) {
    const options = { [name]: 0, [other]: 'id' };
    const error = { code: 'ERR_INVALID_ARG_TYPE',
                    message: `The "options.${name}" property must be of type string or one of null or undefined. Received type number (0)` };
    assert.throws(() => tls.createSecureContext(options), error);
    assert.throws(() => tls.createServer(options), error);
    assert.throws(() => tls.connect({ port: 1, ...options }), error);
  }
  for (const name of ['privateKeyIdentifier', 'privateKeyEngine', 'clientCertEngine'])
    assert.throws(() => tls.createSecureContext({ [name]: 42 }), { code: 'ERR_INVALID_ARG_TYPE' });
  const context = tls.createSecureContext({ key, cert, pfx: null, dhparam: null,
                                            privateKeyIdentifier: null, privateKeyEngine: null,
                                            clientCertEngine: null });
  assert.equal(typeof context.context.loadPKCS12, 'function');
  for (const [method, args] of [['loadPKCS12', [Buffer.from('invalid')]],
                                ['setDHParam', [true]],
                                ['setEngineKey', ['key', 'engine']],
                                ['setClientCertEngine', ['engine']]]) {
    if (typeof context.context[method] === 'function')
      assert.throws(() => context.context[method](...args), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  }
  const server = tls.createServer({ key, cert }, (socket) => socket.end('ok'));
  server.on('tlsClientError', (error) => { throw error; });
  for (const option of retired) {
    assert.throws(() => server.setSecureContext({ key: 'invalid', cert: 'invalid', ...option }),
                  { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
    assert.strictEqual(server.key, key);
    assert.strictEqual(server.cert, cert);
  }
  for (const name of ['privateKeyIdentifier', 'privateKeyEngine', 'clientCertEngine', 'dhparam']) {
    assert.throws(() => server.setSecureContext({ key: 'invalid', [name]: 42 }),
                  { code: 'ERR_INVALID_ARG_TYPE' });
    assert.strictEqual(server.key, key);
    assert.strictEqual(server.cert, cert);
  }
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve, reject) => {
      let data = '';
      const socket = tls.connect({ port: server.address().port, host: '127.0.0.1',
                                   servername: 'localhost', ca });
      socket.on('data', (chunk) => { data += chunk; });
      socket.once('end', () => resolve(data));
      socket.once('error', reject);
    });
    assert.equal(result, 'ok');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
