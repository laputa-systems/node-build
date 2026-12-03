'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');

async function main() {
  for (const bits of [2048, 2056, 3072]) {
    const generated = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
    const width = Math.ceil(bits / 8);
    const publicDer = generated.publicKey.export({ type: 'spki', format: 'der' });
    const privateDer = generated.privateKey.export({ type: 'pkcs8', format: 'der' });
    const owned = {
      publicKey: crypto.createPublicKey({ key: publicDer, type: 'spki', format: 'der' }),
      privateKey: crypto.createPrivateKey({ key: privateDer, type: 'pkcs8', format: 'der' }),
    };
    for (const pair of [generated, owned]) {
      for (const message of [Buffer.alloc(0), Buffer.from('owned modulus width')]) {
        const signature = crypto.privateEncrypt(pair.privateKey, message);
        assert.equal(signature.length, width);
        assert.deepEqual(crypto.publicDecrypt(pair.publicKey, signature), message);
        const options = { key: pair.publicKey, oaepHash: 'sha256' };
        const encrypted = crypto.publicEncrypt(options, message);
        assert.equal(encrypted.length, width);
        assert.deepEqual(crypto.privateDecrypt({ key: pair.privateKey, oaepHash: 'sha256' }, encrypted), message);
        const signed = crypto.sign('sha256', message, pair.privateKey);
        assert.equal(signed.length, width);
        assert(crypto.verify('sha256', message, pair.publicKey, signed));
        const signer = crypto.createSign('sha256');
        signer.update(message);
        const streamed = signer.sign(pair.privateKey);
        assert.equal(streamed.length, width);
        assert(crypto.verify('sha256', message, pair.publicKey, streamed));
      }
      assert.throws(() => crypto.privateEncrypt(pair.privateKey, Buffer.alloc(width - 10)));
      assert.throws(() => crypto.publicEncrypt({ key: pair.publicKey, oaepHash: 'sha256' }, Buffer.alloc(width - 65)));
    }
    const subtle = crypto.webcrypto.subtle;
    const algorithm = { name: 'RSA-OAEP', hash: 'SHA-256' };
    const pub = await subtle.importKey('spki', publicDer, algorithm, false, ['encrypt']);
    const priv = await subtle.importKey('pkcs8', privateDer, algorithm, false, ['decrypt']);
    for (const message of [Buffer.alloc(0), Buffer.from('webcrypto width')]) {
      const encrypted = await subtle.encrypt({ name: 'RSA-OAEP' }, pub, message);
      assert.equal(encrypted.byteLength, width);
      assert.deepEqual(Buffer.from(await subtle.decrypt({ name: 'RSA-OAEP' }, priv, encrypted)), message);
    }
    await assert.rejects(subtle.encrypt({ name: 'RSA-OAEP' }, pub, Buffer.alloc(width - 65)), { name: 'OperationError' });
  }
  console.log('RSA modulus-width operations passed');
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
