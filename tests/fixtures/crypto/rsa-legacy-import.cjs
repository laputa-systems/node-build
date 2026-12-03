'use strict';
const assert = require('assert');
const crypto = require('crypto');
// The 1024-bit key is the pinned upstream WebCrypto rsa_importKey fixture.
const fixtures = require('./rsa-legacy-keys.json');
const mode = process.argv[2] || 'produce';
const input = mode === 'verify' ? JSON.parse(require('fs').readFileSync(0, 'utf8')) : null;
(async () => {
  const output = [];
  for (const { bits, exponent, publicJwk, privateJwk, spki, pkcs8 } of fixtures) {
    const publicKey = crypto.createPublicKey({ key: publicJwk, format: 'jwk' });
    const privateKey = crypto.createPrivateKey({ key: privateJwk, format: 'jwk' });
    assert.deepStrictEqual(publicKey.export({ format: 'jwk' }), publicJwk);
    assert.deepStrictEqual(privateKey.export({ format: 'jwk' }), privateJwk);
    assert.strictEqual(publicKey.asymmetricKeyDetails.modulusLength, bits);
    assert.strictEqual(publicKey.asymmetricKeyDetails.publicExponent, BigInt(exponent));
    for (const [name, publicUsage, privateUsage] of [
      ['RSA-OAEP', 'encrypt', 'decrypt'], ['RSASSA-PKCS1-v1_5', 'verify', 'sign'],
      ['RSA-PSS', 'verify', 'sign'],
    ]) for (const hash of ['SHA-1', 'SHA-256']) {
      for (const [format, key, usages] of [
        ['jwk', publicJwk, [publicUsage]], ['jwk', privateJwk, [privateUsage]],
        ['spki', Buffer.from(spki, 'base64'), [publicUsage]],
        ['pkcs8', Buffer.from(pkcs8, 'base64'), [privateUsage]],
      ]) {
        const imported = await crypto.subtle.importKey(format, key, { name, hash }, true, usages);
        assert.strictEqual(imported.algorithm.modulusLength, bits);
        assert.strictEqual(imported.algorithm.hash.name, hash);
        const result = await crypto.subtle.exportKey(format, imported);
        if (format === 'jwk') assert.strictEqual(result.n, key.n);
        else assert.deepStrictEqual(Buffer.from(result), key);
      }
    }
    const records = [];
    for (let i = 0; i < (bits === 513 ? 32 : 2); i++) {
      const message = Buffer.from(`legacy RSA ${bits}/${i}`);
      const signature = crypto.sign('sha256', message, privateKey);
      assert(crypto.verify('sha256', message, publicKey, signature));
      const pssOptions = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 0 };
      const pss = crypto.sign('sha256', message, { key: privateKey, ...pssOptions });
      assert(crypto.verify('sha256', message, { key: publicKey, ...pssOptions }, pss));
      if (input) {
        assert.deepStrictEqual(signature, Buffer.from(input[output.length][i].signature, 'base64'));
        assert.deepStrictEqual(pss, Buffer.from(input[output.length][i].pss, 'base64'));
      }
      const encrypted = input ? Buffer.from(input[output.length][i].encrypted, 'base64') :
        crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha1', oaepLabel: Buffer.from('label') }, message);
      assert.deepStrictEqual(crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha1', oaepLabel: Buffer.from('label') }, encrypted), message);
      assert.throws(() => crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha1', oaepLabel: Buffer.from('wrong') }, encrypted));
      records.push({ signature: signature.toString('base64'), pss: pss.toString('base64'), encrypted: encrypted.toString('base64') });
    }
    if (bits <= 513) {
      assert.throws(() => crypto.sign('sha512', Buffer.from('x'), privateKey));
      assert.throws(() => crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, Buffer.alloc(0)));
    }
    output.push(records);
  }
  if (mode === 'produce') console.log(JSON.stringify(output));
  else console.log('legacy RSA interoperability passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
