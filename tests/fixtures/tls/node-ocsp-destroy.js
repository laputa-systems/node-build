'use strict';
const tls = require('tls'), fs = require('fs'), assert = require('assert'), path = require('path');
const dir = `${process.argv[2]}${path.sep}`;
const server = tls.createServer({key: fs.readFileSync(dir + 'server-key.pem'), cert: fs.readFileSync(dir + 'server.pem')});
server.on('OCSPRequest', (_cert, _issuer, cb) => cb(null, Buffer.from('response')));
server.on('tlsClientError', () => {});
server.listen(0, '127.0.0.1', () => {
  const client = tls.connect({host: '127.0.0.1', port: server.address().port, servername: 'localhost', ca: fs.readFileSync(dir + 'ca.pem'), requestOCSP: true});
  client.on('OCSPResponse', (response) => { assert.equal(response.toString(), 'response'); client.destroy(); });
  client.on('secureConnect', () => { throw new Error('secureConnect after destroy'); });
  client.on('error', (error) => { throw error; });
  client.on('close', () => server.close());
});
