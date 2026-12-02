'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const p384 = process.argv[4] === 'p384';
const { privateKey, publicKey } = p384 ? crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }) : crypto.generateKeyPairSync('ed25519');
const digest = p384 ? 'sha384' : null;
function tlv(tag, bytes) {
  const len = bytes.length;
  const size = len < 128 ? Buffer.from([len]) : len < 256 ? Buffer.from([0x81, len]) : Buffer.from([0x82, len >> 8, len & 255]);
  return Buffer.concat([Buffer.from([tag]), size, bytes]);
}
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const algorithm = Buffer.from(p384 ? '300a06082a8648ce3d040303' : '300506032b6570', 'hex');
const makeName = (value) => seq(tlv(0x31, seq(Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from(value)))));
const name = makeName('example.test');
const issuer = process.argv[5] === 'mixed-name' ? makeName('EXAMPLE.TEST') : name;
const validFrom = process.argv[5] === 'invalid-time' ? '261326020925Z' : '260101000000Z';
const validity = seq(tlv(0x17, Buffer.from(validFrom)), tlv(0x17, Buffer.from('300101000000Z')));
const spki = publicKey.export({ format: 'der', type: 'spki' });
const extension = (oid, value) => seq(tlv(0x06, oid), tlv(0x04, value));
const san = extension(Buffer.from('551d11', 'hex'), seq(tlv(0x82, Buffer.from('example.test'))));
const eku = extension(Buffer.from('551d25', 'hex'), seq(tlv(0x06, Buffer.from('2b06010505070301', 'hex'))));
const aia = extension(Buffer.from('2b06010505070101', 'hex'), seq(seq(tlv(0x06, Buffer.from('2b06010505073001', 'hex')), tlv(0x86, Buffer.from('https://ocsp.example.test/')))));
const extensions = tlv(0xa3, seq(san, eku, aia));
const tbs = seq(Buffer.from('a003020102020101', 'hex'), algorithm, issuer, validity, name, spki, extensions);
const signature = crypto.sign(digest, tbs, privateKey);
const der = seq(tbs, algorithm, tlv(0x03, Buffer.concat([Buffer.from([0]), signature])));
const certificate = new crypto.X509Certificate(der);
if (process.argv[5] === 'mixed-name') assert.notDeepEqual(certificate.subjectName.raw, certificate.issuerName.raw);
assert.equal(certificate.verify(publicKey), true);
assert.equal(crypto.verify(digest, tbs, publicKey, signature), true);
const altered = Buffer.from(tbs);
altered[altered.length - 1] ^= 1;
assert.equal(crypto.verify(digest, altered, publicKey, signature), false);
fs.writeFileSync(process.argv[2], der);

if (process.argv[3]) fs.writeFileSync(process.argv[3], privateKey.export({ format: 'pem', type: 'pkcs8' }));
