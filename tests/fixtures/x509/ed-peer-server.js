'use strict';
const fs = require('node:fs');
const tls = require('node:tls');
const [cert, key, port, ready] = process.argv.slice(2);
const server = tls.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, (socket) => socket.end());
server.listen(Number(port), '127.0.0.1', () => fs.writeFileSync(ready, String(server.address().port)));
