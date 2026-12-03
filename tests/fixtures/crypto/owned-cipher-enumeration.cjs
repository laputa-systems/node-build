'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Worker, isMainThread, parentPort } = require('node:worker_threads');

const names = ['aes-128-cbc', 'aes-128-gcm', 'aes-192-cbc', 'aes-256-cbc',
               'aes-256-gcm', 'aes128', 'aes192', 'aes256', 'chacha20-poly1305',
               'id-aes128-gcm', 'id-aes256-gcm'];
const reference = process.argv.includes('--reference');
function run() {
  const ciphers = crypto.getCiphers();
  assert.deepEqual(reference ? ciphers.filter((name) => names.includes(name)) : ciphers, names);
  ciphers.pop();
  assert(crypto.getCiphers().includes('id-aes256-gcm'));
  const result = {};
  for (const name of names) {
    const info = crypto.getCipherInfo(name);
    assert(info);
    assert.deepEqual(crypto.getCipherInfo(info.nid), info);
    assert.deepEqual(crypto.getCipherInfo(name, { keyLength: info.keyLength, ivLength: info.ivLength }), info);
    assert.deepEqual(crypto.getCipherInfo(name, { authTagLength: 4 }), info);
    assert.equal(crypto.getCipherInfo(name, { keyLength: info.keyLength + 1 }), undefined);
    const alternateIv = crypto.getCipherInfo(name, { ivLength: 16 + (info.ivLength === 16 ? 1 : 0) });
    if (reference && info.mode === 'gcm') assert.equal(alternateIv.ivLength, 16);
    else assert.equal(alternateIv, undefined);
    const key = Buffer.alloc(info.keyLength, 1);
    const iv = Buffer.alloc(info.ivLength, 2);
    const encrypt = crypto.createCipheriv(name, key, iv);
    const encrypted = Buffer.concat([encrypt.update('cipher '), encrypt.update('round trip'), encrypt.final()]);
    const decrypt = crypto.createDecipheriv(name, key, iv);
    if (info.mode === 'gcm' || name === 'chacha20-poly1305') decrypt.setAuthTag(encrypt.getAuthTag());
    assert.equal(Buffer.concat([decrypt.update(encrypted.subarray(0, 3)),
                                decrypt.update(encrypted.subarray(3)), decrypt.final()]).toString(), 'cipher round trip');
    result[name] = info;
  }
  if (!reference) {
    for (const name of ['aes-128-ctr', 'aes-128-ecb', 'aes-192-gcm', 'sm4', 'des3', 'not-a-cipher'])
      assert.equal(crypto.getCipherInfo(name), undefined);
  }
  assert.throws(() => crypto.getCipherInfo('aes-128-cbc', { keyLength: -1 }), { code: 'ERR_OUT_OF_RANGE' });
  assert.throws(() => crypto.getCipherInfo('aes-128-cbc', { ivLength: 'x' }), { code: 'ERR_INVALID_ARG_TYPE' });
  return result;
}
if (!isMainThread) parentPort.postMessage(run());
else {
  const result = run();
  const worker = new Worker(__filename, { argv: reference ? ['--reference'] : [] });
  worker.once('message', (value) => assert.equal(JSON.stringify(value), JSON.stringify(result)));
  worker.once('exit', (code) => { assert.equal(code, 0); console.log(JSON.stringify(result)); });
}
