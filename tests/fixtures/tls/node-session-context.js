'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const createHash = crypto.createHash;
const algorithms = [];
crypto.createHash = function(algorithm, ...args) {
  algorithms.push(algorithm);
  if (algorithm === 'sha1') throw new Error('SHA-1 session context');
  return createHash.call(this, algorithm, ...args);
};
const tls = require('node:tls');
const server = tls.createServer();
assert.match(server.sessionIdContext, /^[0-9a-f]{32}$/);
assert.ok(algorithms.includes('sha256'));
server.close();
const count = algorithms.length;
const named = tls.createServer({ sessionIdContext: 'explicit' });
assert.equal(named.sessionIdContext, 'explicit');
assert.equal(algorithms.length, count);
named.close();

for (const value of ['a'.repeat(32), 'é'.repeat(16), 'a\0b']) {
  assert.doesNotThrow(() => tls.createSecureContext({ sessionIdContext: value }));
}
for (const value of ['a'.repeat(33), 'é'.repeat(17)]) {
  assert.throws(() => tls.createSecureContext({ sessionIdContext: value }), {
    name: 'TypeError',
    message: /ssl session id context too long/,
  });
}
