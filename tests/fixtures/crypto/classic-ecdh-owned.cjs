'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const output = {};
for (const curve of ['prime256v1', 'secp384r1']) {
  const a = crypto.createECDH(curve);
  const b = crypto.createECDH(curve);
  const empty = {};
  for (const method of ['getPublicKey', 'getPrivateKey']) {
    try { a[method](); } catch (e) { empty[method] = [e.code, e.message]; }
  }
  assert.equal(empty.getPrivateKey[0], 'ERR_CRYPTO_OPERATION_FAILED');
  assert.equal(empty.getPublicKey[0], 'ERR_CRYPTO_OPERATION_FAILED');
  a.setPrivateKey(Buffer.from([1]));
  b.setPrivateKey(Buffer.concat([Buffer.alloc(80), Buffer.from([2])]));
  assert.equal(a.getPrivateKey().toString('hex'), '01');
  assert.equal(b.getPrivateKey().toString('hex'), '02');
  const result = {empty, public: {}, secret: {}};
  for (const form of ['uncompressed', 'compressed', 'hybrid']) {
    const point = b.getPublicKey(null, form);
    result.public[form] = point.toString('hex');
    result.secret[form] = a.computeSecret(point).toString('hex');
    assert.equal(result.secret[form], b.computeSecret(a.getPublicKey()).toString('hex'));
  }
  const invalid = Buffer.alloc(curve === 'prime256v1' ? 65 : 97, 255);
  assert.throws(() => a.computeSecret(invalid), {code: 'ERR_CRYPTO_ECDH_INVALID_PUBLIC_KEY'});
  for (const bad of [Buffer.alloc(0), Buffer.from([0]), Buffer.alloc(100, 255)])
    assert.throws(() => a.setPrivateKey(bad), {code: 'ERR_CRYPTO_INVALID_KEYTYPE'});
  assert.equal(a.getPrivateKey().toString('hex'), '01');
  a.setPublicKey(b.getPublicKey());
  assert.throws(() => a.computeSecret(b.getPublicKey()), {code: 'ERR_CRYPTO_INVALID_KEYPAIR'});
  a.setPrivateKey(Buffer.from([1]));
  assert.equal(a.computeSecret(b.getPublicKey()).toString('hex'), result.secret.uncompressed);
  const onlyPublic = crypto.createECDH(curve);
  onlyPublic.setPublicKey(b.getPublicKey(null, 'compressed'));
  assert.equal(onlyPublic.getPublicKey().toString('hex'), result.public.uncompressed);
  assert.throws(() => onlyPublic.getPrivateKey(), {code: 'ERR_CRYPTO_OPERATION_FAILED'});
  assert.throws(() => onlyPublic.computeSecret(b.getPublicKey()), {code: 'ERR_CRYPTO_OPERATION_FAILED'});
  onlyPublic.setPublicKey(Buffer.from([0]));
  assert.equal(onlyPublic.getPublicKey(null, 'compressed').toString('hex'), '00');
  assert.throws(() => onlyPublic.computeSecret(b.getPublicKey()), {code: 'ERR_CRYPTO_INVALID_KEYPAIR'});
  const generated = crypto.createECDH(curve);
  generated.generateKeys();
  assert.deepEqual(generated.computeSecret(b.getPublicKey()), b.computeSecret(generated.getPublicKey()));
  output[curve] = result;
}
console.log(JSON.stringify(output));
