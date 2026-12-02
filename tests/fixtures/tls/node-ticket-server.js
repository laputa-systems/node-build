'use strict';
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name));
function makeServer() {
  return https.createServer({ cert: read('server.pem'), key: read('server-key.pem') },
                            (req, res) => res.end(req.socket.isSessionReused() ? 'resumed' : 'full'));
}
const first = makeServer();
const second = makeServer();
first.listen(0, '127.0.0.1', () => second.listen(0, '127.0.0.1', () => {
  process.stdout.write(`${first.address().port} ${second.address().port}\n`);
}));
process.on('SIGTERM', () => first.close(() => second.close(() => process.exit(0))));
