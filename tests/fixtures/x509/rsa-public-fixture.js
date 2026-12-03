'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const name = process.argv[3];
const options = name === 'rsa' ? { modulusLength: 2048 } :
  { modulusLength: 2048, hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha384', saltLength: 32 };
const { publicKey, privateKey } = crypto.generateKeyPairSync(name, options);
const spki = publicKey.export({ format: 'der', type: 'spki' });
function tlv(tag, bytes) {
  const len = bytes.length;
  const size = len < 128 ? Buffer.from([len]) : len < 256 ? Buffer.from([0x81, len]) : Buffer.from([0x82, len >> 8, len & 255]);
  return Buffer.concat([Buffer.from([tag]), size, bytes]);
}
const seq = (...values) => tlv(0x30, Buffer.concat(values));
const dn = seq(tlv(0x31, seq(Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from('example.test')))));
const validity = seq(tlv(0x17, Buffer.from('240101000000Z')), tlv(0x18, Buffer.from('22950101000000Z')));
const algorithm = Buffer.from('300d06092a864886f70d01010b0500', 'hex');
const body = seq(Buffer.from('a003020102020101', 'hex'), algorithm, dn, validity, dn, spki);
// The getter examines the public key; this structurally valid certificate's
// signature need not be issued by the same key.
const certificate = seq(body, algorithm, tlv(0x03, Buffer.from([0, 1])));
const message = Buffer.from('certificate public key verification');
const signature = crypto.sign('sha256', message, { key: privateKey, ...(name === 'rsa-pss' ? {
  padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32,
} : {}) });
fs.writeFileSync(process.argv[2], JSON.stringify({
  certificate: certificate.toString('base64'), spki: spki.toString('base64'), signature: signature.toString('base64'),
}));
