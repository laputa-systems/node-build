'use strict';
const crypto = require('node:crypto');
function tlv(tag, bytes) {
  const len = bytes.length;
  const size = len < 128 ? Buffer.from([len]) : len < 256 ? Buffer.from([0x81, len]) : Buffer.from([0x82, len >> 8, len & 255]);
  return Buffer.concat([Buffer.from([tag]), size, bytes]);
}
const seq = (...values) => tlv(0x30, Buffer.concat(values));
const hex = value => Buffer.from(value, 'hex');
const name = seq(tlv(0x31, seq(hex('0603550403'), tlv(0x0c, Buffer.from('verify.test')))));
const validity = seq(tlv(0x17, Buffer.from('240101000000Z')), tlv(0x18, Buffer.from('22950101000000Z')));
const algSha256 = hex('300d06096086480165030402010500');
const algSha384 = hex('300d06096086480165030402020500');
const pss = (mgf, salt = 32) => seq(hex('06092a864886f70d01010a'), seq(
  tlv(0xa0, algSha256), tlv(0xa1, seq(hex('06092a864886f70d010108'), mgf)), tlv(0xa2, Buffer.from([2, 1, salt]))));
const cases = [
  ['rsa', { modulusLength: 2048 }, 'sha256', hex('300d06092a864886f70d01010b0500'), {}],
  ['rsa', { modulusLength: 2048 }, 'sha256', pss(algSha256), { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }],
  ['rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha384', saltLength: 32 }, 'sha256', pss(algSha384), { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }],
  ['ec', { namedCurve: 'prime256v1' }, 'sha256', hex('300a06082a8648ce3d040302'), {}],
  ['ec', { namedCurve: 'secp384r1' }, 'sha384', hex('300a06082a8648ce3d040303'), {}],
  ['ed25519', {}, null, hex('300506032b6570'), {}],
];
const output = [];
for (const [type, options, digest, algorithm, signOptions] of cases) {
  const { privateKey, publicKey: generatedPublic } = crypto.generateKeyPairSync(type, options);
  const otherGenerated = crypto.generateKeyPairSync(type, options).publicKey;
  const spki = generatedPublic.export({ format: 'der', type: 'spki' });
  const publicKey = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const other = crypto.createPublicKey({ key: otherGenerated.export({ format: 'der', type: 'spki' }), format: 'der', type: 'spki' });
  const body = seq(hex('a003020102020101'), algorithm, name, validity, name, spki);
  const signature = crypto.sign(digest, body, { key: privateKey, ...signOptions });
  const cert = (bytes, outer = algorithm) => new crypto.X509Certificate(seq(body, outer, tlv(0x03, Buffer.concat([Buffer.from([0]), bytes]))));
  const bad = Buffer.from(signature); bad[bad.length - 1] ^= 1;
  const certificate = cert(signature);
  let invalid;
  try { certificate.verify(privateKey); } catch (error) { invalid = error.code; }
  output.push([type, certificate.verify(publicKey), certificate.verify(other), cert(bad).verify(publicKey), invalid, cert(signature, hex('300d06092a864886f70d01010b0500')).verify(publicKey)]);
  if (type === 'rsa-pss') {
    const stricter = Buffer.from(spki);
    const salt = stricter.indexOf(hex('a203020120'));
    if (salt < 0) throw new Error('missing RSA-PSS key salt restriction');
    stricter[salt + 4] = 33;
    const key = crypto.createPublicKey({ key: stricter, format: 'der', type: 'spki' });
    output.push(['pss-key-restrictions', certificate.verify(key)]);
  }
}
{
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const imported = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  for (const algorithm of [pss(algSha256, 33), pss(algSha384)]) {
    const body = seq(hex('a003020102020101'), algorithm, name, validity, name, spki);
    const signature = crypto.sign('sha256', body, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
    const cert = new crypto.X509Certificate(seq(body, algorithm, tlv(0x03, Buffer.concat([Buffer.from([0]), signature]))));
    output.push(['pss-constraints', cert.verify(imported)]);
  }
}
console.log(JSON.stringify(output));
