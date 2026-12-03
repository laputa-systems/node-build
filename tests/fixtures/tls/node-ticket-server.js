'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
function makeServer(options = {}) {
  return https.createServer({ cert: read('server.pem'), key: read('server-key.pem'), ...options },
                            (req, res) => {
                              assert.equal(req.socket.getTLSTicket(), undefined);
                              res.end(req.socket.isSessionReused() ? 'resumed' : 'full');
                            });
}
const first = makeServer();
const second = makeServer();
const relaxed = makeServer({ requestCert: true, rejectUnauthorized: false, ca: read('client-ca.pem') });
const expires = makeServer({ sessionTimeout: 1 });
const defaultTimeout = makeServer();
defaultTimeout._sharedCreds.context.setSessionTimeout(0);
first.listen(0, '127.0.0.1', () => second.listen(0, '127.0.0.1', () =>
  relaxed.listen(0, '127.0.0.1', () => expires.listen(0, '127.0.0.1', () =>
    defaultTimeout.listen(0, '127.0.0.1', () => {
      process.stdout.write(`${first.address().port} ${second.address().port} ${relaxed.address().port} ${expires.address().port} ${defaultTimeout.address().port}\n`);
    })))));
process.on('SIGTERM', () => first.close(() => second.close(() => relaxed.close(() => expires.close(() => defaultTimeout.close(() => process.exit(0)))))));
