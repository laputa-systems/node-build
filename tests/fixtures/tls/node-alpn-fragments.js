'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');
const dir = process.argv[2];
const marker = process.argv[3];
const read = (name) => fs.readFileSync(path.join(dir, name));
let calls = 0;
const server = https.createServer({
  key: read('server-key.pem'), cert: read('server.pem'),
  ALPNCallback(info) {
    calls++;
    assert.equal(info.servername, 'localhost');
    assert.deepEqual(info.protocols, ['http/1.1']);
    return 'http/1.1';
  },
}, (req, res) => res.end('fragmented'));
const proxy = net.createServer((downstream) => {
  const upstream = net.connect(server.address().port, '127.0.0.1');
  upstream.pipe(downstream);
  downstream.on('data', (data) => {
    downstream.pause();
    let offset = 0;
    const write = () => {
      if (offset === data.length) return downstream.resume();
      const count = offset < 32 ? 1 : data.length - offset;
      const chunk = data.subarray(offset, offset + count);
      offset += count;
      upstream.write(chunk, () => setImmediate(write));
    };
    write();
  });
  downstream.on('close', () => upstream.destroy());
  upstream.on('error', () => downstream.destroy());
});

async function run() {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  try {
    const result = await new Promise((resolve, reject) => {
      https.get({ host: '127.0.0.1', port: proxy.address().port, servername: 'localhost',
                  ca: read('ca.pem'), ALPNProtocols: ['http/1.1'] }, (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => resolve(data));
      }).on('error', reject);
    });
    assert.equal(result, 'fragmented');
    assert.equal(calls, 1);
    if (process.env.NODE_RUSTLS_CONTRACT === '1') {
      const marks = fs.readFileSync(marker, 'utf8');
      assert.match(marks, /rustls-client-handshake/);
      assert.match(marks, /rustls-server-handshake/);
    }
  } finally {
    await new Promise((resolve) => proxy.close(resolve));
    await new Promise((resolve) => server.close(resolve));
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
