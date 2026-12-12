'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dc = require('node:diagnostics_channel');

let events = 0;
dc.subscribe('crypto.fips.indicator', () => { events++; });
assert(process.allowedNodeEnvironmentFlags.has('--enable-fips-indicator-events'));
crypto.createHash('sha256').update('abc').digest();
crypto.createHmac('sha256', 'key').update('abc').digest();
const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const data = Buffer.from('abc');
assert(crypto.verify('sha256', data, publicKey, crypto.sign('sha256', data, privateKey)));
assert.equal(crypto.getFips(), 0);
setImmediate(() => {
  assert.equal(events, 0);
  console.log('ok');
});
