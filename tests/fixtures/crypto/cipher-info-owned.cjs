'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const reference = process.argv.includes('--reference');
const aliases = {
  'aes-128-cbc': ['AES128', '2.16.840.1.101.3.4.1.2'],
  'aes-192-cbc': ['aes192', '2.16.840.1.101.3.4.1.22'],
  'aes-256-cbc': ['aes256', '2.16.840.1.101.3.4.1.42'],
  'aes-128-gcm': ['ID-AES128-GCM', '2.16.840.1.101.3.4.1.6'],
  'aes-256-gcm': ['id-aes256-gcm', '2.16.840.1.101.3.4.1.46'],
  'chacha20-poly1305': ['CHACHA20-POLY1305'],
};
const result = {};
for (const [name, names] of Object.entries(aliases)) {
  const info = crypto.getCipherInfo(name);
  assert(info);
  for (const alias of names) assert.deepEqual(crypto.getCipherInfo(alias), info);
  assert.deepEqual(crypto.getCipherInfo(info.nid), info);
  assert.deepEqual(crypto.getCipherInfo(name, {keyLength: info.keyLength, ivLength: info.ivLength}), info);
  assert.equal(crypto.getCipherInfo(name, {keyLength: info.keyLength - 1}), undefined);
  assert.equal(crypto.getCipherInfo(name, {keyLength: 0}), undefined);
  if (!reference || info.mode !== 'gcm') assert.equal(crypto.getCipherInfo(name, {ivLength: 0}), undefined);
  if (!reference) assert.equal(crypto.getCipherInfo(name, {ivLength: info.ivLength + 1}), undefined);
  result[name] = info;
}
for (const name of ['nonexistent-cipher-xyz', 'aes-123-cbc', '', 0, 2147483647, -1])
  assert.equal(crypto.getCipherInfo(name), undefined);
if (!reference) for (const name of ['aes-128-ctr', 'aes-192-gcm', 'aes-256-ecb', 'des-ede3-cbc'])
  assert.equal(crypto.getCipherInfo(name), undefined);
assert.throws(() => crypto.getCipherInfo('aes-128-cbc', {keyLength: -1}), {code: 'ERR_OUT_OF_RANGE'});
assert.throws(() => crypto.getCipherInfo('aes-128-cbc', {ivLength: '12'}), {code: 'ERR_INVALID_ARG_TYPE'});
console.log(JSON.stringify(result));
