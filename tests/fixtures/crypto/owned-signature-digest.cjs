'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { Worker, isMainThread } = require('node:worker_threads');
const fixtures = path.join(__dirname, '..');
const rsa = crypto.createPrivateKey(fs.readFileSync(path.join(fixtures, 'test-key.pem')));
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
const message = Buffer.from('owned signature digest');

function exercise() {
  for (const key of [rsa, ec]) {
    const pub = crypto.createPublicKey(key);
    for (const digest of ['sha256', 'RSA-SHA384', 'sha3-256',
                          '2.16.840.1.101.3.4.2.1', '2.16.840.1.101.3.4.2.8']) {
      const signature = crypto.sign(digest, message, key);
      assert(crypto.verify(digest, message, pub, signature));
      assert(!crypto.verify(digest, Buffer.from('wrong'), pub, signature));
      const sign = crypto.createSign(digest);
      sign.update(message.subarray(0, 5));
      sign.update(message.subarray(5));
      const streamed = sign.sign(key);
      const verify = crypto.createVerify(digest);
      verify.update(message);
      assert(verify.verify(pub, streamed));
      assert(crypto.verify(digest, message, pub, streamed));
      assert.throws(() => sign.update(message), { code: 'ERR_CRYPTO_INVALID_STATE' });
    }
    const signature = crypto.sign(null, Buffer.alloc(0), key);
    assert(crypto.verify(null, Buffer.alloc(0), pub, signature));
  }
  const p521 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp521r1' });
  for (const digest of ['sha256', 'RSA-SHA3-256', '2.16.840.1.101.3.4.2.2']) {
    const classic = crypto.createSign(digest).update(message).sign(p521.privateKey);
    assert(crypto.createVerify(digest).update(message).verify(p521.publicKey, classic));
  }
  const ed = crypto.generateKeyPairSync('ed25519');
  assert(crypto.verify(null, message, ed.publicKey, crypto.sign(null, message, ed.privateKey)));
  const slh = crypto.generateKeyPairSync('slh-dsa-sha2-128s');
  assert(crypto.verify(null, message, slh.publicKey, crypto.sign(null, message, slh.privateKey)));
}

async function main() {
  exercise();
  if (!isMainThread) return;
  await new Promise((resolve, reject) => {
    const worker = new Worker(__filename);
    worker.once('error', reject);
    worker.once('exit', (code) => code === 0 ? resolve() : reject(new Error(`worker exit ${code}`)));
  });
  for (const key of [rsa, ec]) {
    const signature = await new Promise((resolve, reject) => {
      crypto.sign('sha256', message, key, (error, value) => error ? reject(error) : resolve(value));
    });
    const valid = await new Promise((resolve, reject) => {
      crypto.verify('sha256', message, crypto.createPublicKey(key), signature,
                    (error, value) => error ? reject(error) : resolve(value));
    });
    assert(valid);
  }
  const subtle = crypto.webcrypto.subtle;
  for (const [key, algorithm, signing] of [
    [rsa, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, { name: 'RSASSA-PKCS1-v1_5' }],
    [ec, { name: 'ECDSA', namedCurve: 'P-256' }, { name: 'ECDSA', hash: 'SHA-256' }],
  ]) {
    const priv = await subtle.importKey('pkcs8', key.export({ type: 'pkcs8', format: 'der' }), algorithm, false, ['sign']);
    const pub = await subtle.importKey('spki', crypto.createPublicKey(key).export({ type: 'spki', format: 'der' }), algorithm, false, ['verify']);
    const signature = await subtle.sign(signing, priv, message);
    assert(await subtle.verify(signing, pub, signature, message));
    assert(!(await subtle.verify(signing, pub, signature, Buffer.from('wrong'))));
  }
  console.log('signature digest behavior passed');
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
