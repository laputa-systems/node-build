'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const fixture = fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-private.der'));
const privateKey = crypto.createPrivateKey({ key: fixture, format: 'der', type: 'pkcs1' });
const publicKey = crypto.createPublicKey(privateKey);
const readTls = (name) => fs.readFileSync(path.join(__dirname, '..', 'tls', name));
const clientCert = new crypto.X509Certificate(readTls('client.pem'));
const clientKey = crypto.createPrivateKey(readTls('client-key.pem'));
for (const cert of [clientCert, structuredClone(clientCert)]) {
  assert.equal(cert.checkPrivateKey(clientKey), true);
  assert.equal(cert.checkPrivateKey(privateKey), false);
}
assert.equal(new crypto.X509Certificate(readTls('server.pem')).checkPrivateKey(clientKey), false);
const message = Buffer.from('owned RSA interoperability');
const password = Buffer.from([0x70, 0, 0x77]);
assert.equal(privateKey.asymmetricKeyType, 'rsa');
assert.equal(publicKey.asymmetricKeyDetails.modulusLength, 2048);
assert.equal(publicKey.asymmetricKeyDetails.publicExponent, 65537n);
assert(privateKey.equals(crypto.createPrivateKey({ key: fixture, format: 'der', type: 'pkcs1' })));
for (const format of ['der', 'pem']) {
  for (const type of ['pkcs1', 'pkcs8']) {
    const data = privateKey.export({ format, type });
    assert(crypto.createPrivateKey({ key: data, format, type }).equals(privateKey));
  }
  for (const type of ['pkcs1', 'spki']) {
    const data = publicKey.export({ format, type });
    assert(crypto.createPublicKey({ key: data, format, type }).equals(publicKey));
  }
  const data = privateKey.export({ format, type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: password });
  assert(crypto.createPrivateKey({ key: data, format, type: 'pkcs8', passphrase: password }).equals(privateKey));
  const encrypted = { key: data, format, type: 'pkcs8' };
  for (const open of [crypto.createPrivateKey, crypto.createPublicKey,
    (key) => crypto.sign('sha256', message, key)]) {
    assert.throws(() => open(encrypted), (error) => {
      assert.equal(error.code, format === 'pem' ?
        'ERR_OSSL_CRYPTO_INTERRUPTED_OR_CANCELLED' : 'ERR_MISSING_PASSPHRASE');
      console.log(JSON.stringify([error.name, error.message, error.code,
        error.library, error.reason, error.opensslErrorStack]));
      return true;
    });
  }
}
const publicDer = publicKey.export({ format: 'der', type: 'pkcs1' });
assert.throws(() => crypto.createPublicKey({ key: publicDer.subarray(0, -1), format: 'der', type: 'pkcs1' }), { name: 'Error' });
assert.throws(() => crypto.createPublicKey({ key: publicKey.export({ format: 'der', type: 'spki' }), format: 'der', type: 'pkcs1' }), { name: 'Error' });
for (const key of [privateKey, publicKey]) {
  const jwk = key.export({ format: 'jwk' });
  const imported = key.type === 'private' ? crypto.createPrivateKey({ key: jwk, format: 'jwk' }) :
    crypto.createPublicKey({ key: jwk, format: 'jwk' });
  assert(imported.equals(key));
}
for (const digest of ['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512']) {
  for (const [padding, saltLength] of [
    [crypto.constants.RSA_PKCS1_PADDING, undefined],
    [crypto.constants.RSA_PKCS1_PSS_PADDING, 0],
    [crypto.constants.RSA_PKCS1_PSS_PADDING, crypto.constants.RSA_PSS_SALTLEN_DIGEST],
    [crypto.constants.RSA_PKCS1_PSS_PADDING, crypto.constants.RSA_PSS_SALTLEN_MAX_SIGN],
  ]) {
    const options = { key: privateKey, padding, saltLength };
    const verifyOptions = { key: publicKey, padding, saltLength };
    const signature = crypto.sign(digest, message, options);
    assert(crypto.verify(digest, message, verifyOptions, signature));
    const altered = Buffer.from(signature);
    altered[0] ^= 1;
    assert.equal(crypto.verify(digest, message, verifyOptions, altered), false);
    const streamSignature = crypto.createSign(digest).update(message).sign(options);
    assert(crypto.createVerify(digest).update(message).verify(verifyOptions, streamSignature));
  }
}
const recoveredSignature = crypto.privateEncrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, message);
assert.deepEqual(crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, recoveredSignature), message);
assert.throws(() => crypto.privateEncrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.alloc(246)));
const badRecoveredSignature = Buffer.from(recoveredSignature);
badRecoveredSignature[0] ^= 1;
assert.throws(() => crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, badRecoveredSignature));
const leadingKey = crypto.createPrivateKey({ key: fs.readFileSync(path.join(__dirname, 'stock-rsa-2050.pk8')), format: 'der', type: 'pkcs8' });
const leadingPublic = crypto.createPublicKey(leadingKey);
const leadingSignature = fs.readFileSync(path.join(__dirname, 'stock-rsa-2050-leading-zero.sig'));
const leadingMessage = fs.readFileSync(path.join(__dirname, 'stock-rsa-2050-leading-zero.msg'));
assert.equal(leadingSignature[0], 0);
assert.deepEqual(crypto.publicDecrypt({ key: leadingPublic, padding: crypto.constants.RSA_PKCS1_PADDING }, leadingSignature.subarray(1)),
  Buffer.concat([Buffer.from('3031300d060960864801650304020105000420', 'hex'), crypto.createHash('sha256').update(leadingMessage).digest()]));
assert.equal(crypto.verify('sha256', leadingMessage, leadingPublic, leadingSignature.subarray(1)), false);
// Wycheproof RSA-OAEP SHA-256, tcId 1, d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9.
for (const bits of [3072, 4096]) {
  const key = crypto.createPrivateKey({ key: fs.readFileSync(path.join(__dirname, `wycheproof-${bits}-sha256.pk8`)), format: 'der', type: 'pkcs8' });
  assert.equal(key.asymmetricKeyDetails.modulusLength, bits);
  const ciphertext = fs.readFileSync(path.join(__dirname, `wycheproof-${bits}-sha256-1.ct`));
  assert.deepEqual(crypto.privateDecrypt({ key, oaepHash: 'sha256' }, ciphertext), Buffer.alloc(0));
  const signature = crypto.sign('sha256', message, key);
  assert(crypto.verify('sha256', message, crypto.createPublicKey(key), signature));
}
const label = Buffer.from('oaep label');
const ciphertext = crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256', oaepLabel: label }, message);
assert.deepEqual(crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha256', oaepLabel: label }, ciphertext), message);
assert.throws(() => crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha256', oaepLabel: Buffer.from('wrong') }, ciphertext),
  { code: 'ERR_OSSL_RSA_OAEP_DECODING_ERROR' });
(async () => {
  const subtle = crypto.webcrypto.subtle;
  const pub = await subtle.importKey('spki', publicKey.export({ format: 'der', type: 'spki' }),
    { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);
  const priv = await subtle.importKey('pkcs8', privateKey.export({ format: 'der', type: 'pkcs8' }),
    { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
  const encrypted = await subtle.encrypt({ name: 'RSA-OAEP', label }, pub, message);
  assert.deepEqual(Buffer.from(await subtle.decrypt({ name: 'RSA-OAEP', label }, priv, encrypted)), message);
  await assert.rejects(subtle.decrypt({ name: 'RSA-OAEP', label: Buffer.from('wrong') }, priv, encrypted));
  process.stdout.write('owned RSA contract passed\n');
})().catch((error) => { console.error(error); process.exitCode = 1; });
