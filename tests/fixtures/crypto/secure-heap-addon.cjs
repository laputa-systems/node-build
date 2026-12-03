'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const addon = require(process.argv[2]);
const owned = process.argv[3] === 'owned';
const { internalBinding } = require('internal/test/binding');
const { secureBuffer } = internalBinding('crypto');
const sandbox = !!process.config.variables.v8_enable_sandbox;

(async () => {
  let ordinary = secureBuffer(64);
  assert.ok(ordinary.every((byte) => byte === 0));
  assert.equal(addon.isSecure(ordinary), false);
  assert.equal(addon.init(), true);
  ordinary.fill(0xa5);
  ordinary = null;
  for (let i = 0; i < 4; i++) { global.gc(); await new Promise(setImmediate); }

  let secure = secureBuffer(64);
  assert.ok(secure.every((byte) => byte === 0));
  assert.equal(addon.isSecure(secure), !sandbox);
  assert.equal(addon.used() > 0, !sandbox);
  secure.fill(0x5a);
  secure = null;
  for (let i = 0; i < 8 && addon.used() !== 0; i++) { global.gc(); await new Promise(setImmediate); }
  assert.equal(addon.used(), 0);
  let alice = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  let bob = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  let left = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
  let right = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
  assert.deepEqual(left, right);
  assert.equal(addon.isSecure(left), owned && !sandbox);
  let kem = crypto.encapsulate(alice.publicKey);
  let recovered = crypto.decapsulate(alice.privateKey, kem.ciphertext);
  assert.deepEqual(kem.sharedKey, recovered);
  assert.equal(addon.isSecure(kem.sharedKey), owned && !sandbox);
  assert.equal(addon.isSecure(recovered), owned && !sandbox);
  let asyncSecret = await new Promise((resolve, reject) =>
    crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey },
      (error, value) => error ? reject(error) : resolve(value)));
  assert.deepEqual(asyncSecret, left);
  assert.equal(addon.isSecure(asyncSecret), owned && !sandbox);
  let asyncKem = await new Promise((resolve, reject) =>
    crypto.encapsulate(alice.publicKey, (error, value) => error ? reject(error) : resolve(value)));
  let asyncRecovered = await new Promise((resolve, reject) =>
    crypto.decapsulate(alice.privateKey, asyncKem.ciphertext,
      (error, value) => error ? reject(error) : resolve(value)));
  assert.deepEqual(asyncKem.sharedKey, asyncRecovered);
  assert.equal(addon.isSecure(asyncKem.sharedKey), owned && !sandbox);
  assert.equal(addon.isSecure(asyncRecovered), owned && !sandbox);
  left = null; right = null; kem = null; recovered = null;
  asyncSecret = null; asyncKem = null; asyncRecovered = null; alice = null; bob = null;
  for (let i = 0; i < 8 && addon.used() !== 0; i++) { global.gc(); await new Promise(setImmediate); }
  if (owned) {
    assert.equal(addon.used(), 0);
    assert.equal(addon.done(), true);
  }

  assert.match(crypto.randomUUID(), /^[0-9a-f-]{36}$/);
  assert.match(crypto.randomUUID({ disableEntropyCache: true }), /^[0-9a-f-]{36}$/);
  console.log('secure heap provenance passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
