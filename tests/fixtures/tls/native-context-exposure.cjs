'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const addon = require(process.argv[2]);

const fixtures = path.join(__dirname, '..');
const cert = fs.readFileSync(path.join(fixtures, 'test-cert.pem'));
const key = fs.readFileSync(path.join(fixtures, 'test-key.pem'));

function checkRepeatedGetSSLCtxExposure() {
  const context = tls.createSecureContext({ cert, key });
  const first = addon.getContext(context);
  assert.equal(addon.hasDefaults(first), true);
  addon.mutate(first);
  const second = addon.getContext(context);
  assert.equal(addon.mutationMask(second), 31);
}

function checkRepeatedExternalGetterExposure() {
  const context = tls.createSecureContext({ cert, key });
  const first = context.context._external;
  assert.equal(addon.hasDefaults(first), true);
  addon.mutate(first);
  const second = context.context._external;
  assert.equal(addon.hasMutations(second), true);
}

function checkCrossMechanismExposure() {
  const context = tls.createSecureContext({ cert, key });
  const first = context.context._external;
  assert.equal(addon.hasDefaults(first), true);
  addon.mutate(first);
  assert.equal(addon.hasMutations(addon.getContext(context)), true);
}

function checkCloseAndReinitialize() {
  const context = tls.createSecureContext({ cert, key });
  assert.equal(addon.hasDefaults(addon.getContext(context)), true);
  context.context.close();
  assert.equal(addon.isNull(addon.getContext(context)), true);
  assert.equal(addon.isNull(context.context._external), true);
  context.context.init('TLS_method', 0, 0);
  assert.equal(addon.hasDefaults(context.context._external), true);
}

async function checkRustlsHandshake() {
  const server = tls.createServer({ cert, key }, (socket) => {
    socket.end('rustls handshake ok');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = tls.connect({
    host: '127.0.0.1',
    port: server.address().port,
    servername: 'localhost',
    rejectUnauthorized: false,
  });
  try {
    await once(client, 'secureConnect');
    let received = '';
    client.setEncoding('utf8');
    client.on('data', (chunk) => { received += chunk; });
    await once(client, 'end');
    assert.equal(received, 'rustls handshake ok');
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  checkRepeatedGetSSLCtxExposure();
  checkRepeatedExternalGetterExposure();
  checkCrossMechanismExposure();
  checkCloseAndReinitialize();
  await checkRustlsHandshake();
  console.log('native context exposure passed');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
