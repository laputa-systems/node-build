'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
const key = read('server-key.pem');
const cert = read('server.pem');
const ca = read('ca.pem');

function recordReader(socket, records, handshakes = false) {
  let pending = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 5) {
      const length = pending.readUInt16BE(3);
      if (pending.length < length + 5) break;
      if (pending[0] === 23 || (handshakes && pending[0] === 22)) records.push(length);
      pending = pending.subarray(length + 5);
    }
  });
}

function receive(socket, size) {
  return new Promise((resolve, reject) => {
    let count = 0;
    function onData(chunk) {
      count += chunk.length;
      if (count === size) { socket.off('data', onData); socket.off('error', reject); resolve(); }
      else if (count > size) reject(new Error(`received ${count}, expected ${size}`));
    }
    socket.on('data', onData);
    socket.once('error', reject);
  });
}

async function runCase(version, senderRole, initial) {
  let serverSocket;
  let resolveServer;
  const serverReady = new Promise((resolve) => { resolveServer = resolve; });
  const selected = tls.createSecureContext({ key, cert });
  const server = tls.createServer({ key, cert, minVersion: version, maxVersion: version,
    ALPNCallback({ protocols }) {
      if (senderRole === 'server') {
        assert.equal(this.setMaxSendFragment(initial), true);
        assert.equal(this.setMaxSendFragment(511), false);
      }
      return protocols[0];
    },
    SNICallback(_name, callback) { callback(null, selected); },
  }, (socket) => { serverSocket = socket; resolveServer(); });
  server.on('tlsClientError', (error) => { throw error; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const fromClient = [];
  const fromServer = [];
  const proxy = net.createServer((downstream) => {
    const upstream = net.connect(server.address().port, '127.0.0.1');
    recordReader(downstream, fromClient);
    recordReader(upstream, fromServer);
    downstream.pipe(upstream);
    upstream.pipe(downstream);
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  const client = tls.connect({ port: proxy.address().port, host: '127.0.0.1', ca,
                               servername: 'localhost', minVersion: version, maxVersion: version,
                               ALPNProtocols: ['fragment-test'] });
  try {
    if (senderRole === 'client') {
      assert.equal(client.setMaxSendFragment(initial), true);
      assert.equal(client.setMaxSendFragment(16385), false);
    }
    await Promise.all([new Promise((resolve, reject) => {
      client.once('secureConnect', resolve);
      client.once('error', reject);
    }), serverReady]);
    const ready = receive(client, 1);
    serverSocket.write(Buffer.from('r'));
    await ready;
    const sender = senderRole === 'client' ? client : serverSocket;
    const receiver = senderRole === 'client' ? serverSocket : client;
    const records = senderRole === 'client' ? fromClient : fromServer;
    for (const [size, effective] of [[initial, initial], [512, 512], [16384, 512]]) {
      if (size !== initial) assert.equal(sender.setMaxSendFragment(size), true);
      records.length = 0;
      const received = receive(receiver, 5000);
      sender.write(Buffer.alloc(5000, 7));
      await received;
      assert(records.length > 0, 'no application records captured');
      const maximum = Math.max(...records);
      assert(maximum <= Math.min(effective, 5000) + 256, `${version} ${senderRole} ${size}: ${maximum}`);
      assert(maximum >= Math.min(effective, 5000), `${version} ${senderRole} ${size}: ${maximum}`);
    }
  } finally {
    client.destroy();
    if (serverSocket) serverSocket.destroy();
    await Promise.all([new Promise((resolve) => proxy.close(resolve)),
                       new Promise((resolve) => server.close(resolve))]);
  }
}


async function runHandshakeCase(version) {
  const fromClient = [];
  const fromServer = [];
  const chain = Buffer.concat(Array(6).fill(cert));
  const selected = tls.createSecureContext({ key, cert: chain });
  let serverSocket;
  let resolveServer;
  const ready = new Promise((resolve) => { resolveServer = resolve; });
  const server = tls.createServer({ key, cert: chain, minVersion: version, maxVersion: version,
    ALPNCallback({ protocols }) {
      assert.equal(this.setMaxSendFragment(512), true);
      return protocols[0];
    },
    SNICallback(_name, callback) { callback(null, selected); },
  }, (socket) => { serverSocket = socket; resolveServer(); });
  server.on('tlsClientError', (error) => { throw error; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const proxy = net.createServer((downstream) => {
    const upstream = net.connect(server.address().port, '127.0.0.1');
    recordReader(downstream, fromClient, true);
    recordReader(upstream, fromServer, true);
    downstream.pipe(upstream);
    upstream.pipe(downstream);
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  const protocols = Array.from({ length: 90 }, (_, i) => `protocol-${String(i).padStart(3, '0')}`);
  const client = tls.connect({ port: proxy.address().port, host: '127.0.0.1', ca,
                               servername: 'localhost', minVersion: version, maxVersion: version,
                               ALPNProtocols: protocols });
  try {
    assert.equal(client.setMaxSendFragment(512), true);
    await Promise.all([new Promise((resolve, reject) => {
      client.once('secureConnect', resolve);
      client.once('error', reject);
    }), ready]);
    const received = receive(client, 1);
    serverSocket.write(Buffer.from('r'));
    await received;
    for (const [role, records] of [['client', fromClient], ['server', fromServer]]) {
      assert(records.length > 1, `${version} ${role}: expected fragmented handshake`);
      const maximum = Math.max(...records);
      assert(maximum <= 512 + 256, `${version} ${role} handshake: ${maximum}`);
    }
  } finally {
    client.destroy();
    if (serverSocket) serverSocket.destroy();
    await Promise.all([new Promise((resolve) => proxy.close(resolve)),
                       new Promise((resolve) => server.close(resolve))]);
  }
}


async function runCacheCase() {
  let requested = 512;
  let serverSocket;
  let resolveServer;
  const server = tls.createServer({ key, cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2',
    ALPNCallback({ protocols }) {
      assert.equal(this.setMaxSendFragment(requested), true);
      return protocols[0];
    },
  }, (socket) => { serverSocket = socket; resolveServer(); });
  server.on('tlsClientError', (error) => { throw error; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let records;
  const proxy = net.createServer((downstream) => {
    const upstream = net.connect(server.address().port, '127.0.0.1');
    recordReader(upstream, records);
    downstream.pipe(upstream);
    upstream.pipe(downstream);
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  try {
    for (const limit of [512, 16384]) {
      requested = limit;
      records = [];
      const ready = new Promise((resolve) => { resolveServer = resolve; });
      const client = tls.connect({ port: proxy.address().port, host: '127.0.0.1', ca,
                                   servername: 'localhost', maxVersion: 'TLSv1.2',
                                   ALPNProtocols: ['fragment-test'] });
      await Promise.all([new Promise((resolve, reject) => {
        client.once('secureConnect', resolve);
        client.once('error', reject);
      }), ready]);
      records.length = 0;
      const received = receive(client, 5000);
      serverSocket.write(Buffer.alloc(5000, 7));
      await received;
      const maximum = Math.max(...records);
      assert(maximum >= Math.min(limit, 5000) && maximum <= Math.min(limit, 5000) + 256,
             `cached context ${limit}: ${maximum}`);
      client.destroy();
      serverSocket.destroy();
    }
  } finally {
    await Promise.all([new Promise((resolve) => proxy.close(resolve)),
                       new Promise((resolve) => server.close(resolve))]);
  }
}

(async () => {
  await runCacheCase();
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    await runHandshakeCase(version);
    for (const sender of ['client', 'server'])
      for (const initial of [1200, 16384]) await runCase(version, sender, initial);
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
