'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const [fixtures, mode, caPath, expected, replacement] = process.argv.slice(2);
let context;
if (mode === 'snapshot') {
  context = tls.createSecureContext();
  fs.copyFileSync(replacement, caPath);
}
const server = tls.createServer({ key: fs.readFileSync(path.join(fixtures, 'server-key.pem')),
                                  cert: fs.readFileSync(path.join(fixtures, 'server.pem')) },
                                (socket) => socket.end());
server.on('tlsClientError', () => {});
server.listen(0, '127.0.0.1', () => {
  const options = { host: '127.0.0.1', port: server.address().port, servername: 'localhost' };
  if (mode === 'explicit') options.ca = fs.readFileSync(caPath);
  if (context) options.secureContext = context;
  const client = tls.connect(options);
  client.once('secureConnect', () => {
    assert.equal(expected, 'ok');
    assert.equal(client.authorized, true);
    client.end();
    server.close();
  });
  client.once('error', (error) => {
    if (expected === 'rejected') {
      assert.equal(error.code, 'INVALID_PURPOSE');
    } else {
      assert.equal(expected, 'restricted');
      assert.match(error.message, /auxiliary trust restrictions/);
    }
    server.close();
  });
});
