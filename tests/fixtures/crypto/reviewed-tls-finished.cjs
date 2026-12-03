'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const source = process.cwd();
const readKey = (name) => fs.readFileSync(path.join(source, 'test/fixtures/keys', name));
const key = readKey('agent1-key.pem');
const cert = readKey('agent1-cert.pem');
const ca = readKey('ca1-cert.pem');
const payload = Buffer.from('reviewed TLS finished retirement payload');
const response = Buffer.from('reviewed TLS finished retirement response');
const unsupported = {
  code: 'ERR_CRYPTO_OPERATION_FAILED',
  message: 'TLS finished messages are not supported',
};

function assertUnavailable(socket) {
  for (const name of ['getFinished', 'getPeerFinished']) {
    assert.throws(() => socket[name](), unsupported, 'finished method must fail explicitly');
  }
}

async function main() {
  let received = Buffer.alloc(0);
  const server = tls.createServer({ key, cert }, (socket) => {
    assertUnavailable(socket);
    socket.on('data', (chunk) => { received = Buffer.concat([received, chunk]); });
    socket.on('end', () => {
      assert.deepEqual(received, payload, 'server received the known client payload');
      socket.end(response);
    });
  });
  server.on('tlsClientError', (error) => { throw error; });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  try {
    const reply = await new Promise((resolve, reject) => {
      const client = tls.connect({
        host: '127.0.0.1',
        port: server.address().port,
        servername: 'agent1',
        ca,
      });
      let receivedReply = Buffer.alloc(0);
      client.on('error', reject);
      assertUnavailable(client);
      client.on('data', (chunk) => { receivedReply = Buffer.concat([receivedReply, chunk]); });
      client.once('secureConnect', () => {
        assert.equal(client.authorized, true, 'loopback server certificate is authorized');
        assertUnavailable(client);
        client.end(payload);
      });
      client.once('end', () => resolve(receivedReply));
    });
    assert.deepEqual(reply, response, 'client received the known server response');
    process.stdout.write('reviewed-retirement:tls-finished\n');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
