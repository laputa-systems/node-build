'use strict';
const c = require('node:crypto');
const assert = require('node:assert/strict');
const algorithms = [
  ['aes-128-cbc', 16, false], ['AES192', 24, false], ['aes-256-cbc', 32, false],
  ['id-aes128-gcm', 16, true], ['aes-256-gcm', 32, true],
  ['chacha20-poly1305', 32, true],
  ['2.16.840.1.101.3.4.1.2', 16, false], ['2.16.840.1.101.3.4.1.6', 16, true],
];
const result = {};
for (const [name, length, aead] of algorithms) {
  const key = Buffer.alloc(length, 17);
  const iv = Buffer.alloc(aead ? 12 : 16, 9);
  const message = Buffer.from('streamed cipher context parity 0123456789');
  const encrypt = c.createCipheriv(name, key, iv);
  if (aead) encrypt.setAAD(Buffer.from('additional authenticated data'));
  const ciphertext = Buffer.concat([encrypt.update(message.subarray(0, 7)),
                                    encrypt.update(message.subarray(7)), encrypt.final()]);
  const tag = aead ? encrypt.getAuthTag() : undefined;
  const decrypt = c.createDecipheriv(name, key, iv);
  if (aead) {
    decrypt.setAAD(Buffer.from('additional authenticated data'));
    decrypt.setAuthTag(tag);
  }
  assert.deepEqual(Buffer.concat([decrypt.update(ciphertext.subarray(0, 11)),
                                 decrypt.update(ciphertext.subarray(11)), decrypt.final()]), message);
  const invalid = c.createDecipheriv(name, key, iv);
  if (aead) {
    invalid.setAAD(Buffer.from('additional authenticated data'));
    const wrong = Buffer.from(tag); wrong[0] ^= 1; invalid.setAuthTag(wrong);
  } else ciphertext[ciphertext.length - 1] ^= 1;
  invalid.update(ciphertext);
  assert.throws(() => invalid.final());
  let badKey, badIv;
  try { c.createCipheriv(name, Buffer.alloc(length - 1), iv); } catch (e) { badKey = e.code; }
  try { c.createCipheriv(name, key, Buffer.alloc(0)); } catch (e) { badIv = e.code; }
  assert.equal(badKey, 'ERR_CRYPTO_INVALID_KEYLEN');
  assert.equal(badIv, 'ERR_CRYPTO_INVALID_IV');
  result[name] = {ciphertext: ciphertext.toString('hex'), tag: tag?.toString('hex'), badKey, badIv};
}
for (const [name, length, tags] of [['aes-128-gcm', 16, [4, 12, 16]],
                                    ['chacha20-poly1305', 32, [4, 12, 16]]]) {
  for (const authTagLength of tags) {
    const key = Buffer.alloc(length, 4), iv = Buffer.alloc(12, 5);
    const cipher = c.createCipheriv(name, key, iv, {authTagLength});
    cipher.setAAD(Buffer.from('aad'));
    if (process.argv.includes('--product') && authTagLength !== 16) {
      cipher.update('tagged');
      assert.throws(() => cipher.final(), {message: 'Unsupported state or unable to authenticate data'});
      continue;
    }
    const encrypted = Buffer.concat([cipher.update('tagged'), cipher.final()]);
    const tag = cipher.getAuthTag();
    assert.equal(tag.length, authTagLength);
    const decipher = c.createDecipheriv(name, key, iv, {authTagLength});
    decipher.setAAD(Buffer.from('aad'));
    decipher.setAuthTag(tag);
    assert.equal(Buffer.concat([decipher.update(encrypted), decipher.final()]).toString(), 'tagged');
    if (authTagLength === 16) result[name + ':' + authTagLength] = encrypted.toString('hex') + ':' + tag.toString('hex');
  }
}
const aligned = Buffer.alloc(32, 8);
const raw = c.createCipheriv('aes-128-cbc', Buffer.alloc(16), Buffer.alloc(16));
raw.setAutoPadding(false);
const rawCiphertext = Buffer.concat([raw.update(aligned), raw.final()]);
const rawDecrypt = c.createDecipheriv('aes-128-cbc', Buffer.alloc(16), Buffer.alloc(16));
rawDecrypt.setAutoPadding(false);
assert.deepEqual(Buffer.concat([rawDecrypt.update(rawCiphertext), rawDecrypt.final()]), aligned);
result.unpadded = rawCiphertext.toString('hex');
const noPadding = c.createCipheriv('aes-128-cbc', Buffer.alloc(16), Buffer.alloc(16));
noPadding.setAutoPadding(false);
assert.throws(() => { noPadding.update('short'); noPadding.final(); });
console.log(JSON.stringify(result));
