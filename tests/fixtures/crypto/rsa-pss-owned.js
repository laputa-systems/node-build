'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const fixture = (name) => fs.readFileSync(path.join(__dirname, name));
const privateDer = fixture('stock-pss-mgf384.pk8');
const publicDer = fixture('stock-pss-mgf384.spki');
const message = fixture('stock-pss-mgf384.msg');
const privateKey = crypto.createPrivateKey({ key: privateDer, format: 'der', type: 'pkcs8' });
const publicKey = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
// Stock accepts bytes after the PKCS#8 object but rejects extra fields inside it.
const privateOuterTrailing = Buffer.concat([privateDer, Buffer.from([0])]);
const privateWithTrailing = crypto.createPrivateKey({ key: privateOuterTrailing, format: 'der', type: 'pkcs8' });
assert.deepEqual(privateWithTrailing.export({ format: 'der', type: 'pkcs8' }), privateDer);
assert.equal(privateDer[1], 0x82);
const privateInnerTrailing = Buffer.concat([privateDer, Buffer.from([0x05, 0])]);
privateInnerTrailing.writeUInt16BE(privateInnerTrailing.readUInt16BE(2) + 2, 2);
assert.throws(() => crypto.createPrivateKey({ key: privateInnerTrailing, format: 'der', type: 'pkcs8' }));
assert.equal(publicDer[1], 0x82);
const publicInnerTrailing = Buffer.concat([publicDer, Buffer.from([0x05, 0])]);
publicInnerTrailing.writeUInt16BE(publicInnerTrailing.readUInt16BE(2) + 2, 2);
assert.throws(() => crypto.createPublicKey({ key: publicInnerTrailing, format: 'der', type: 'spki' }));
// Optional PKCS#8 attributes are validated, then omitted by normalized export.
for (const hex of ['a000', 'a013301106092a864886f70d01091431041e020041', 'a00e300506012a3100300506012b3100']) {
  const attribute = Buffer.from(hex, 'hex');
  const withAttributes = Buffer.concat([privateDer, attribute]);
  withAttributes.writeUInt16BE(withAttributes.readUInt16BE(2) + attribute.length, 2);
  const imported = crypto.createPrivateKey({ key: withAttributes, format: 'der', type: 'pkcs8' });
  assert.deepEqual(imported.asymmetricKeyDetails, detailsForAttributes());
  assert.deepEqual(imported.export({ format: 'der', type: 'pkcs8' }), privateDer);
}
function detailsForAttributes() {
  return { modulusLength: 2048, publicExponent: 65537n, hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha384', saltLength: 32 };
}
for (const hex of ['a00100', 'a005300306012a', 'a000a000', 'a00a300806012a3103050100', 'a009300706012a31020000', 'a00a300806012a31031e0100', 'a00b300906012a310402020001', 'a00a300806012a3103030108']) {
  const attribute = Buffer.from(hex, 'hex');
  const invalid = Buffer.concat([privateDer, attribute]);
  invalid.writeUInt16BE(invalid.readUInt16BE(2) + attribute.length, 2);
  assert.throws(() => crypto.createPrivateKey({ key: invalid, format: 'der', type: 'pkcs8' }));
}
const projected = crypto.createPublicKey(privateKey);
const details = detailsForAttributes();
for (const key of [privateKey, publicKey, projected]) {
  assert.equal(key.asymmetricKeyType, 'rsa-pss');
  assert.deepEqual(key.asymmetricKeyDetails, details);
}
assert.deepEqual(projected.export({ format: 'der', type: 'spki' }), publicDer);
assert.deepEqual(privateKey.export({ format: 'der', type: 'pkcs8' }), privateDer);
for (const key of [privateKey, publicKey]) {
  assert.throws(() => key.export({ format: 'der', type: 'pkcs1' }), { code: 'ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS' });
  assert.throws(() => key.export({ format: 'jwk' }), { code: 'ERR_CRYPTO_JWK_UNSUPPORTED_KEY_TYPE' });
}
for (const format of ['pem', 'der']) {
  const serialized = privateKey.export({ format, type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: Buffer.from([1, 0, 2]) });
  const imported = crypto.createPrivateKey({ key: serialized, format, type: 'pkcs8', passphrase: Buffer.from([1, 0, 2]) });
  assert.equal(imported.asymmetricKeyType, 'rsa-pss');
  assert.deepEqual(imported.asymmetricKeyDetails, details);
}
const signature = fixture('stock-pss-mgf384.sig');
assert(crypto.verify('sha256', message, { key: publicKey, saltLength: 32 }, signature));
assert.throws(() => crypto.sign('sha384', message, privateKey));
assert.throws(() => crypto.sign('sha256', message, { key: privateKey, saltLength: 31 }));
assert.throws(() => crypto.sign('sha256', message, { key: privateKey, saltLength: -2 }));
assert.throws(() => crypto.sign('sha256', message, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }));
const maximumSalt = crypto.sign('sha256', message, { key: privateKey, saltLength: -3 });
assert(crypto.verify('sha256', message, { key: publicKey, saltLength: -3 }, maximumSalt));
assert(crypto.verify('sha256', message, { key: publicKey, saltLength: -2 }, maximumSalt));
assert.equal(crypto.verify('sha256', message, publicKey, maximumSalt), false);
assert.throws(() => crypto.sign('sha256', message, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }));
assert.throws(() => crypto.publicEncrypt(publicKey, message));
const otherDer = Buffer.from(publicDer);
const marker = Buffer.from('a203020120', 'hex');
const at = otherDer.indexOf(marker);
assert(at >= 0);
otherDer[at + 4] = 48;
const other = crypto.createPublicKey({ key: otherDer, format: 'der', type: 'spki' });
assert(publicKey.equals(other));
const ordinary = crypto.createPrivateKey({ key: fixture('stock-pss-mgf384.pk1'), format: 'der', type: 'pkcs1' });
assert(!publicKey.equals(crypto.createPublicKey(ordinary)));
const sha1Mgf = crypto.createPrivateKey({ key: fixture('stock-pss-mgf1-sha1.pk8'), format: 'der', type: 'pkcs8' });
const sha1MgfPublic = crypto.createPublicKey(sha1Mgf);
assert.equal(sha1Mgf.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha1');
assert.deepEqual(sha1MgfPublic.export({ format: 'der', type: 'spki' }), fixture('stock-pss-mgf1-sha1.spki'));
assert(crypto.verify('sha256', fixture('stock-pss-mgf1-sha1.msg'), { key: sha1MgfPublic, saltLength: 32 }, fixture('stock-pss-mgf1-sha1.sig')));
const unrestricted = crypto.createPrivateKey({ key: fixture('stock-pss-unrestricted.pk8'), format: 'der', type: 'pkcs8' });
assert.equal(unrestricted.asymmetricKeyType, 'rsa-pss');
assert.deepEqual(unrestricted.asymmetricKeyDetails, { modulusLength: 2048, publicExponent: 65537n });
assert.deepEqual(crypto.createPublicKey(unrestricted).export({ format: 'der', type: 'spki' }), fixture('stock-pss-unrestricted.spki'));
assert(crypto.verify('sha384', message, crypto.createPublicKey(unrestricted), crypto.sign('sha384', message, unrestricted)));
assert.throws(() => crypto.sign('sha256', message, { key: unrestricted, padding: crypto.constants.RSA_PKCS1_PADDING }));
const invalidVerifyOptions = [
  ['sha384', {}, 'ERR_OSSL_DIGEST_NOT_ALLOWED'],
  ['sha256', { padding: crypto.constants.RSA_PKCS1_PADDING }, 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE'],
  ['sha256', { padding: 1234 }, 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE'],
  ['sha256', { saltLength: 31 }, 'ERR_OSSL_PSS_SALTLEN_TOO_SMALL'],
];
for (const [digest, options, code] of invalidVerifyOptions) {
  assert.throws(() => crypto.verify(digest, message, { key: publicKey, ...options }, signature), { code });
  const stream = crypto.createVerify(digest).update(message);
  assert.equal(stream.verify({ key: publicKey, ...options }, signature), false);
}
const wrongSignature = Buffer.from(signature);
wrongSignature[0] ^= 1;
assert.equal(crypto.verify('sha256', message, publicKey, wrongSignature), false);
assert.equal(crypto.createVerify('sha256').update(message).verify(publicKey, wrongSignature), false);
(async () => {
  for (const [digest, options, code] of invalidVerifyOptions) {
    await assert.rejects(new Promise((resolve, reject) => {
      crypto.verify(digest, message, { key: publicKey, ...options }, signature,
        (error, valid) => error ? reject(error) : resolve(valid));
    }), { code });
  }
  const mismatch = await new Promise((resolve, reject) => {
    crypto.verify('sha256', message, publicKey, wrongSignature,
      (error, valid) => error ? reject(error) : resolve(valid));
  });
  assert.equal(mismatch, false);
  for (const name of ['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5']) {
    const usage = name === 'RSA-OAEP' ? 'encrypt' : 'verify';
    await assert.rejects(crypto.webcrypto.subtle.importKey('spki', publicDer,
      { name, hash: 'SHA-256' }, true, [usage]), { name: 'DataError' });
  }
  assert.throws(() => privateKey.toCryptoKey({ name: 'RSA-PSS', hash: 'SHA-256' }, true, ['sign']), { name: 'DataError' });
  process.stdout.write('RSA-PSS restrictions passed\n');
})().catch((error) => { console.error(error); process.exitCode = 1; });
