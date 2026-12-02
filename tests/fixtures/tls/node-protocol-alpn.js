'use strict';

const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { SSL_OP_NO_TLSv1_3 } = require('node:crypto').constants;
const fixtures = process.argv[2];
const read = (name) => fs.readFileSync(path.join(fixtures, name));
const key = read('server-key.pem');
const cert = read('server.pem');
const values = [];
const snapshot = (socket) => [socket.getProtocol(), socket._handle.getALPNNegotiatedProtocol()];

for (const isServer of [false, true]) {
  for (const options of [{}, { maxVersion: 'TLSv1.2' }]) {
    const socket = new tls.TLSSocket(new net.Socket(), {
      isServer, secureContext: tls.createSecureContext(options),
    });
    values.push(snapshot(socket));
    socket.destroy();
  }
}

async function pending(options, mutateContext = false) {
  const secureContext = mutateContext ? tls.createSecureContext() : undefined;
  const server = net.createServer((peer) => {
    peer.once('data', () => {
      if (mutateContext) secureContext.context.setMaxProto(0x0303);
      values.push(snapshot(client));
      client.destroy();
      peer.destroy();
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const client = tls.connect({ port: server.address().port, host: '127.0.0.1',
                               rejectUnauthorized: false, secureContext, ...options });
  await new Promise((resolve) => client.once('close', resolve));
  await new Promise((resolve) => server.close(resolve));
}

async function connected(version, protocols) {
  const server = tls.createServer({ key, cert, minVersion: version, maxVersion: version,
                                    ALPNProtocols: protocols }, (socket) => {
    values.push(snapshot(socket));
    socket.end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const client = tls.connect({ port: server.address().port, host: '127.0.0.1',
                               rejectUnauthorized: false, minVersion: version,
                               maxVersion: version, ALPNProtocols: protocols });
  client.once('secureConnect', () => values.push(snapshot(client)));
  client.resume();
  await new Promise((resolve, reject) => { client.once('close', resolve); client.once('error', reject); });
  await new Promise((resolve) => server.close(resolve));
}

async function run() {
  await pending({});
  await pending({ maxVersion: 'TLSv1.2' });
  await pending({ minVersion: 'TLSv1.3' });
  await pending({ secureOptions: SSL_OP_NO_TLSv1_3 });
  await pending({}, true);
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    for (const protocol of [undefined, Buffer.from([3, 0, 0x80, 0xff]), ['h2'], ['http/1.1']])
      await connected(version, protocol);
  }
  process.stdout.write(`${JSON.stringify(values)}\n`);
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
