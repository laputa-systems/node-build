'use strict';
const assert = require('node:assert/strict');
const { createHmac, subtle } = require('node:crypto');

(async () => {
  const retired = { name: 'NotSupportedError', message: 'Unrecognized algorithm name' };
  for (const length of [128, 192, 256]) {
    await assert.rejects(subtle.generateKey({ name: 'AES-KW', length }, false, ['wrapKey', 'unwrapKey']), retired);
    await assert.rejects(subtle.importKey('raw', new Uint8Array(length / 8), 'AES-KW', false, ['wrapKey', 'unwrapKey']), retired);
  }
  const wrappingKey = await subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['wrapKey', 'unwrapKey']);
  const keyToWrap = await subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', true, ['encrypt']);
  const shortKey = await subtle.importKey('raw', new Uint8Array(8), { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);
  await assert.rejects(subtle.wrapKey('raw', shortKey, wrappingKey, 'AES-KW'), retired);
  await assert.rejects(subtle.wrapKey('raw', keyToWrap, wrappingKey, 'AES-KW'), retired);
  for (const byteLength of [0, 8, 16, 23]) {
    await assert.rejects(subtle.unwrapKey('raw', new Uint8Array(byteLength), wrappingKey, 'AES-KW',
                                          'HKDF', false, ['deriveBits']), retired);
  }
  const iv = new Uint8Array(12);
  const message = new Uint8Array([1, 2, 3]);
  const encrypted = await subtle.encrypt({ name: 'AES-GCM', iv }, keyToWrap, message);
  const keyForDecrypt = await subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['decrypt']);
  assert.deepEqual(new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv }, keyForDecrypt, encrypted)), message);
  const signature = await subtle.sign('HMAC', shortKey, message);
  assert.deepEqual(Buffer.from(signature), createHmac('sha256', Buffer.alloc(8)).update(message).digest());
  process.stdout.write('reviewed-retirement:aes-kw-short-input\n');
})().catch((error) => { console.error(error); process.exitCode = 1; });
