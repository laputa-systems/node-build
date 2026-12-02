'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
function tlv(tag, bytes) {
  const len = bytes.length;
  const size = len < 128 ? Buffer.from([len]) : len < 256 ? Buffer.from([0x81, len]) : Buffer.from([0x82, len >> 8, len & 255]);
  return Buffer.concat([Buffer.from([tag]), size, bytes]);
}
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const algorithm = Buffer.from('300506032b6570', 'hex');
const name = seq(tlv(0x31, seq(Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from('example.test')))));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('300101000000Z')));
const spki = publicKey.export({ format: 'der', type: 'spki' });
const tbs = seq(Buffer.from('a003020102020101', 'hex'), algorithm, name, validity, name, spki);
const signature = crypto.sign(null, tbs, privateKey);
const der = seq(tbs, algorithm, tlv(0x03, Buffer.concat([Buffer.from([0]), signature])));
const certificate = new crypto.X509Certificate(der);
assert.equal(certificate.verify(publicKey), true);
assert.equal(crypto.verify(null, tbs, publicKey, signature), true);
const altered = Buffer.from(tbs);
altered[altered.length - 1] ^= 1;
assert.equal(crypto.verify(null, altered, publicKey, signature), false);
fs.writeFileSync(process.argv[2], der);
