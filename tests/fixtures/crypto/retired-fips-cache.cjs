'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Worker, isMainThread } = require('node:worker_threads');

async function exercise() {
  for (let i = 0; i < 5; i++) {
    const hashes = crypto.getHashes();
    assert(hashes.includes('sha256'));
    hashes.length = 0;
    assert(crypto.getHashes().includes('sha256'));
    assert(crypto.getCiphers().includes('aes-128-gcm'));
    assert(crypto.getCurves().includes('prime256v1'));
    assert.equal(crypto.createHash('sha256').update('abc').digest('hex'),
                 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    assert.equal(crypto.createHmac('sha256', 'key').update('abc').digest('hex'),
                 '9c196e32dc0175f86f4b1cb89289d6619de6bee699e4c378e68309ed97a1a6ab');
    const a = crypto.createECDH('prime256v1');
    const b = crypto.createECDH('prime256v1');
    a.generateKeys();
    b.generateKeys();
    assert.deepEqual(a.computeSecret(b.getPublicKey()), b.computeSecret(a.getPublicKey()));
    assert.equal((await crypto.subtle.digest('SHA-256', Buffer.from('abc'))).byteLength, 32);
  }
}

exercise().then(() => {
  if (isMainThread) {
    const worker = new Worker(__filename);
    worker.on('error', (err) => { throw err; });
    worker.on('exit', (code) => assert.equal(code, 0));
  }
}).catch((err) => { throw err; });
