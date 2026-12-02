'use strict';
const c = require('node:crypto');
const assert = require('node:assert/strict');
const {privateKey, publicKey} = c.generateKeyPairSync('ed25519');
function tlv(tag, bytes) {
  const len = bytes.length;
  const size = len < 128 ? Buffer.from([len]) : len < 256 ? Buffer.from([0x81, len]) : Buffer.from([0x82, len >> 8, len & 255]);
  return Buffer.concat([Buffer.from([tag]), size, bytes]);
}
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const oid = Buffer.from('300506032b6570', 'hex');
const name = seq(tlv(0x31, seq(Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from('example.test')))));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('300101000000Z')));
const subjectPublicKeyInfo = publicKey.export({format: 'der', type: 'spki'});
const tbs = seq(Buffer.from('a003020102020101', 'hex'), oid, name, validity, name, subjectPublicKeyInfo);
const signature = c.sign(null, tbs, privateKey);
const certificateDer = seq(tbs, oid, tlv(0x03, Buffer.concat([Buffer.from([0]), signature])));
const certificate = new c.X509Certificate(certificateDer);
const certificatePem = `-----BEGIN CERTIFICATE-----\n${certificateDer.toString('base64')}\n-----END CERTIFICATE-----\n`;
assert.deepEqual(c.createPublicKey(certificatePem).export({format: 'der', type: 'spki'}), subjectPublicKeyInfo);
assert.equal(certificate.checkPrivateKey(privateKey), true);
assert.equal(certificate.verify(publicKey), true);
const other = c.generateKeyPairSync('ed25519');
const rsa = c.generateKeyPairSync('rsa', {modulusLength: 2048});
const rsaPem = rsa.publicKey.export({format: 'pem', type: 'pkcs1'});
assert.deepEqual(c.createPublicKey(certificatePem + rsaPem).export({format: 'der', type: 'spki'}),
                 rsa.publicKey.export({format: 'der', type: 'spki'}));
const otherPem = other.publicKey.export({format: 'pem', type: 'spki'});
assert.deepEqual(c.createPublicKey(certificatePem + rsaPem + otherPem).export({format: 'der', type: 'spki'}),
                 other.publicKey.export({format: 'der', type: 'spki'}));
assert.deepEqual(c.createPublicKey(certificatePem + otherPem).export({format: 'der', type: 'spki'}),
                 other.publicKey.export({format: 'der', type: 'spki'}));
assert.equal(certificate.checkPrivateKey(other.privateKey), false);
assert.equal(certificate.verify(other.publicKey), false);
// The inner and outer signature AlgorithmIdentifiers must agree exactly.
const mismatchedTbs = seq(Buffer.from('a003020102020101', 'hex'),
                          seq(Buffer.from('06032b6570', 'hex'), Buffer.from('0500', 'hex')),
                          name, validity, name, subjectPublicKeyInfo);
const mismatchedSignature = c.sign(null, mismatchedTbs, privateKey);
const mismatched = new c.X509Certificate(seq(mismatchedTbs, oid,
    tlv(0x03, Buffer.concat([Buffer.from([0]), mismatchedSignature]))));
assert.equal(mismatched.verify(publicKey), false);
const brokenSignature = Buffer.from(signature);
brokenSignature[0] ^= 1;
const broken = new c.X509Certificate(seq(tbs, oid,
    tlv(0x03, Buffer.concat([Buffer.from([0]), brokenSignature]))));
assert.equal(broken.verify(publicKey), false);
