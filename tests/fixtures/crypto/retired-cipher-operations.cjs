'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

async function main() {
  for (const make of [crypto.createCipheriv, crypto.createDecipheriv]) {
    assert.throws(() => make('aes-192-gcm', Buffer.alloc(24), Buffer.alloc(12)),
                  { code: 'ERR_OSSL_EVP_UNSUPPORTED' });
  }
  const retired = [
    ['aes-128-ctr', 16, 16], ['aes-128-cfb', 16, 16], ['aes-128-ecb', 16, 0],
    ['des-ede3-cbc', 24, 8], ['sm4-cbc', 16, 16],
  ];
  for (const [name, keyLength, ivLength] of retired) {
    const key = Buffer.alloc(keyLength);
    const iv = ivLength ? Buffer.alloc(ivLength) : null;
    for (const make of [crypto.createCipheriv, crypto.createDecipheriv])
      assert.throws(() => make(name, key, iv), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  }
  assert.throws(() => crypto.createCipheriv('not-a-cipher', Buffer.alloc(16), Buffer.alloc(16)),
                { code: 'ERR_CRYPTO_UNKNOWN_CIPHER' });
  for (const name of ['AES-CTR', 'AES-KW', 'AES-OCB'])
    await assert.rejects(crypto.subtle.generateKey({ name, length: 128 }, true, ['encrypt']),
                         { name: 'NotSupportedError' });
  for (const name of ['aes-128-gcm', 'aes-256-gcm', 'chacha20-poly1305']) {
    const key = Buffer.alloc(name === 'aes-128-gcm' ? 16 : 32);
    assert.throws(() => crypto.createCipheriv(name, key, Buffer.alloc(8)));
    assert.throws(() => {
      const cipher = crypto.createCipheriv(name, key, Buffer.alloc(12), { authTagLength: 12 });
      cipher.update('x');
      cipher.final();
    });
  }
  const key192 = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 192 }, true, ['encrypt']);
  await assert.rejects(crypto.subtle.encrypt({ name: 'AES-GCM', iv: Buffer.alloc(12) }, key192, Buffer.from('x')));
  for (const name of ['AES-CBC', 'AES-GCM']) {
    const key = await crypto.subtle.generateKey({ name, length: 128 }, true, ['encrypt', 'decrypt']);
    const params = { name, iv: Buffer.alloc(name === 'AES-CBC' ? 16 : 12) };
    const data = Buffer.from('owned webcrypto cipher');
    const encrypted = await crypto.subtle.encrypt(params, key, data);
    assert.deepEqual(Buffer.from(await crypto.subtle.decrypt(params, key, encrypted)), data);
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const encoded = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'fixture' });
  const decoded = crypto.createPrivateKey({ key: encoded, passphrase: 'fixture' });
  const message = Buffer.from('encrypted key round trip');
  assert(crypto.verify('sha256', message, publicKey, crypto.sign('sha256', message, decoded)));
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
