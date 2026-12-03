'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Worker, isMainThread, parentPort } = require('node:worker_threads');
const { promisify } = require('node:util');

function exercise(publicKey, privateKey) {
  const message = Buffer.from('RSA generation admission interop');
  const signature = crypto.sign('sha256', message, privateKey);
  assert(crypto.verify('sha256', message, publicKey, signature));
}

async function main() {
  if (!isMainThread) {
    const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    exercise(pair.publicKey, pair.privateKey);
    parentPort.postMessage('worker-ok');
    return;
  }
  const sync = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  exercise(sync.publicKey, sync.privateKey);
  const encrypted = sync.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'fixture' });
  const imported = crypto.createPrivateKey({ key: encrypted, passphrase: 'fixture' });
  exercise(sync.publicKey, imported);
  const workerResult = () => new Promise((resolve, reject) => {
    const worker = new Worker(__filename);
    worker.once('message', resolve);
    worker.once('error', reject);
    worker.once('exit', (code) => { if (code !== 0) reject(new Error(`worker exited ${code}`)); });
  });
  const [asyncPair, web, firstWorker, secondWorker] = await Promise.all([
    promisify(crypto.generateKeyPair)('rsa', { modulusLength: 2048 }),
    crypto.webcrypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']),
    workerResult(), workerResult(),
  ]);
  exercise(asyncPair.publicKey, asyncPair.privateKey);
  const data = new TextEncoder().encode('webcrypto');
  const signature = await crypto.webcrypto.subtle.sign('RSASSA-PKCS1-v1_5', web.privateKey, data);
  assert(await crypto.webcrypto.subtle.verify('RSASSA-PKCS1-v1_5', web.publicKey, signature, data));
  assert.equal(firstWorker, 'worker-ok');
  assert.equal(secondWorker, 'worker-ok');
  console.log('RSA generation sync, async, WebCrypto, encrypted export and Worker: ok');
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
