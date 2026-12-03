'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

async function run() {
  const certificate = new crypto.X509Certificate(fs.readFileSync(path.join(__dirname, 'x25519-fixture-cert.pem')));
  const certificateKey = crypto.createPrivateKey(fs.readFileSync(path.join(__dirname, 'x25519-fixture-key.pem')));
  assert.equal(certificate.publicKey.asymmetricKeyType, 'x25519');
  assert.equal(certificate.checkPrivateKey(certificateKey), true);
  assert.deepEqual(certificate.publicKey.export({format: 'jwk'}), crypto.createPublicKey(certificateKey).export({format: 'jwk'}));
  const alice = crypto.generateKeyPairSync('x25519');
  assert.equal(certificate.checkPrivateKey(alice.privateKey), false);
  const bob = await new Promise((resolve, reject) => {
    crypto.generateKeyPair('x25519', (error, publicKey, privateKey) =>
      error ? reject(error) : resolve({publicKey, privateKey}));
  });
  assert.equal(alice.privateKey.asymmetricKeyType, 'x25519');
  assert.deepEqual(crypto.createPublicKey(alice.privateKey).export({format: 'jwk'}),
                   alice.publicKey.export({format: 'jwk'}));
  const secret = crypto.diffieHellman({privateKey: alice.privateKey, publicKey: bob.publicKey});
  assert.equal(secret.length, 32);
  assert.deepEqual(secret, crypto.diffieHellman({privateKey: bob.privateKey, publicKey: alice.publicKey}));
  assert.deepEqual(secret, crypto.diffieHellman({privateKey: structuredClone(alice.privateKey),
                                                 publicKey: structuredClone(bob.publicKey)}));
  const asyncSecret = await new Promise((resolve, reject) => {
    crypto.diffieHellman({privateKey: alice.privateKey, publicKey: bob.publicKey},
                         (error, value) => error ? reject(error) : resolve(value));
  });
  assert.deepEqual(secret, asyncSecret);
  const kem = crypto.encapsulate(alice.publicKey);
  assert.equal(kem.ciphertext.length, 32);
  assert.deepEqual(kem.sharedKey, crypto.decapsulate(alice.privateKey, kem.ciphertext));
  const asyncKem = await new Promise((resolve, reject) => {
    crypto.encapsulate(alice.publicKey, (error, value) => error ? reject(error) : resolve(value));
  });
  const asyncDecapsulated = await new Promise((resolve, reject) => {
    crypto.decapsulate(alice.privateKey, asyncKem.ciphertext, (error, value) => error ? reject(error) : resolve(value));
  });
  assert.deepEqual(asyncKem.sharedKey, asyncDecapsulated);
  if (process.env.NODE_REFERENCE) {
    const child = spawnSync(process.env.NODE_REFERENCE, ['-e', `
      const c = require('node:crypto');
      let text = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', chunk => text += chunk);
      process.stdin.on('end', () => {
        const value = JSON.parse(text);
        const key = c.createPrivateKey(value.key);
        const secret = c.decapsulate(key, Buffer.from(value.ciphertext, 'base64'));
        const encapsulated = c.encapsulate(c.createPublicKey(key));
        process.stdout.write(JSON.stringify({secret: secret.toString('base64'),
          ciphertext: encapsulated.ciphertext.toString('base64'),
          sharedKey: encapsulated.sharedKey.toString('base64')}));
      });
    `], {input: JSON.stringify({key: alice.privateKey.export({format: 'pem', type: 'pkcs8'}),
                                ciphertext: kem.ciphertext.toString('base64')}), encoding: 'utf8', timeout: 15000});
    assert.equal(child.status, 0, child.stderr);
    const reference = JSON.parse(child.stdout);
    assert.deepEqual(kem.sharedKey, Buffer.from(reference.secret, 'base64'));
    assert.deepEqual(crypto.decapsulate(alice.privateKey, Buffer.from(reference.ciphertext, 'base64')),
                     Buffer.from(reference.sharedKey, 'base64'));
  }
  for (const format of ['der', 'pem', 'jwk']) {
    const privateOptions = format === 'jwk' ? {format} : {format, type: 'pkcs8'};
    const publicOptions = format === 'jwk' ? {format} : {format, type: 'spki'};
    const privateKey = crypto.createPrivateKey({key: alice.privateKey.export(privateOptions), ...privateOptions});
    const publicKey = crypto.createPublicKey({key: bob.publicKey.export(publicOptions), ...publicOptions});
    assert.deepEqual(secret, crypto.diffieHellman({privateKey, publicKey}));
  }
  for (const format of ['der', 'pem']) {
    const options = {format, type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: 'test password'};
    const key = crypto.createPrivateKey({key: alice.privateKey.export(options),
                                         format, type: 'pkcs8', passphrase: options.passphrase});
    assert.deepEqual(secret, crypto.diffieHellman({privateKey: key, publicKey: bob.publicKey}));
  }
  const encoded = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding: {format: 'der', type: 'spki'},
    privateKeyEncoding: {format: 'pem', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: 'test password'},
  });
  const encodedPrivate = crypto.createPrivateKey({key: encoded.privateKey, passphrase: 'test password'});
  const encodedPublic = crypto.createPublicKey({key: encoded.publicKey, format: 'der', type: 'spki'});
  assert.deepEqual(crypto.createPublicKey(encodedPrivate).export({format: 'jwk'}), encodedPublic.export({format: 'jwk'}));
  const bad = alice.privateKey.export({format: 'jwk'});
  bad.x = Buffer.alloc(32).toString('base64url');
  assert.throws(() => crypto.createPrivateKey({key: bad, format: 'jwk'}));
  const badVersion = alice.privateKey.export({format: 'der', type: 'pkcs8'});
  badVersion[4] = 2;
  assert.throws(() => crypto.createPrivateKey({key: badVersion, format: 'der', type: 'pkcs8'}), {
    name: 'Error', code: 'ERR_OSSL_ASN1_AUX_ERROR',
    message: 'error:06800064:asn1 encoding routines::aux error',
  });
  const zero = crypto.createPublicKey({key: {kty: 'OKP', crv: 'X25519', x: Buffer.alloc(32).toString('base64url')}, format: 'jwk'});
  assert.throws(() => crypto.encapsulate(zero), {code: 'ERR_CRYPTO_OPERATION_FAILED'});
  for (const length of [31, 32, 33]) {
    assert.throws(() => crypto.decapsulate(alice.privateKey, Buffer.alloc(length)),
                  {code: 'ERR_CRYPTO_OPERATION_FAILED'});
  }
  assert.throws(() => crypto.diffieHellman({privateKey: alice.privateKey, publicKey: zero}), {
    name: 'Error', code: 'ERR_OSSL_FAILED_DURING_DERIVATION',
    message: 'error:1C8000A4:Provider routines::failed during derivation',
  });
  const wrongType = {
    name: 'Error', code: 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE',
    message: 'error:03000096:digital envelope routines::operation not supported for this keytype',
  };
  assert.throws(() => crypto.sign(null, Buffer.from('x'), alice.privateKey), wrongType);
  assert.throws(() => crypto.createSign('sha256').update('x').sign(alice.privateKey), wrongType);
  assert.throws(() => crypto.createVerify('sha256').update('x').verify(alice.publicKey, Buffer.alloc(64)), wrongType);
  assert.throws(() => crypto.publicEncrypt(alice.publicKey, Buffer.from('x')), wrongType);
  const subtle = crypto.webcrypto.subtle;
  const pair = await subtle.generateKey({name: 'X25519'}, true, ['deriveBits']);
  const cloned = structuredClone(pair.privateKey);
  const peer = await subtle.importKey('raw', Buffer.from(bob.publicKey.export({format: 'jwk'}).x, 'base64url'),
    {name: 'X25519'}, true, []);
  const webSecret = Buffer.from(await subtle.deriveBits({name: 'X25519', public: peer}, pair.privateKey, 256));
  assert.deepEqual(webSecret, Buffer.from(await subtle.deriveBits({name: 'X25519', public: peer}, cloned, 256)));
  const webPublic = crypto.createPublicKey({key: await subtle.exportKey('spki', pair.publicKey), format: 'der', type: 'spki'});
  assert.deepEqual(webSecret, crypto.diffieHellman({privateKey: bob.privateKey, publicKey: webPublic}));
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
