'use strict';
const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
const { subtle } = webcrypto;
const message = Buffer.from('webcrypto oaep contract');
const label = Buffer.from('label');
async function run() {
  for (const hash of ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']) {
    const algorithm = { name: 'RSA-OAEP', modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), hash };
    const pair = await subtle.generateKey(algorithm, true, ['encrypt', 'decrypt']);
    const publicDer = await subtle.exportKey('spki', pair.publicKey);
    const privateDer = await subtle.exportKey('pkcs8', pair.privateKey);
    const importedPublic = await subtle.importKey('spki', publicDer, { name: 'RSA-OAEP', hash }, true, ['encrypt']);
    const importedPrivate = await subtle.importKey('pkcs8', privateDer, { name: 'RSA-OAEP', hash }, true, ['decrypt']);
    for (const [pub, priv] of [[pair.publicKey, pair.privateKey], [importedPublic, importedPrivate]]) {
      const data = await subtle.encrypt({ name: 'RSA-OAEP', label }, pub, message);
      assert.deepEqual(Buffer.from(await subtle.decrypt({ name: 'RSA-OAEP', label }, priv, data)), message);
      await assert.rejects(subtle.decrypt({ name: 'RSA-OAEP', label: Buffer.from('wrong') }, priv, data),
                           { name: 'OperationError' });
      await assert.rejects(subtle.encrypt({ name: 'RSA-OAEP' }, priv, message), { name: 'InvalidAccessError' });
      await assert.rejects(subtle.decrypt({ name: 'RSA-OAEP' }, pub, data), { name: 'InvalidAccessError' });
    }
  }
  console.log('webcrypto oaep contract passed');
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
