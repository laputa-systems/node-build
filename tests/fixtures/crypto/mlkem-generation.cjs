'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { promisify } = require('node:util');
const generate = promisify(crypto.generateKeyPair);
const mode = process.argv[2];

async function main() {
  if (mode === 'produce') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');
    const { ciphertext, sharedKey } = crypto.encapsulate(publicKey);
    console.log(JSON.stringify({
      privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      ciphertext: ciphertext.toString('base64'), sharedKey: sharedKey.toString('base64'),
    }));
  } else if (mode === 'verify') {
    const data = JSON.parse(fs.readFileSync(0, 'utf8'));
    const privateKey = crypto.createPrivateKey({ key: Buffer.from(data.privateKey, 'base64'),
      type: 'pkcs8', format: 'der' });
    assert.deepEqual(crypto.decapsulate(privateKey, Buffer.from(data.ciphertext, 'base64')),
      Buffer.from(data.sharedKey, 'base64'));
    console.log('generated ML-KEM exchange passed');
  } else if (mode === 'generate-only') {
    crypto.generateKeyPairSync('ml-kem-768');
    await generate('ml-kem-768');
    await crypto.webcrypto.subtle.generateKey('ML-KEM-768', true, ['encapsulateBits', 'decapsulateBits']);
    console.log('owned ML-KEM generators passed');
  } else if (mode === 'contract') {
    for (const keys of [crypto.generateKeyPairSync('ml-kem-768'), await generate('ml-kem-768')]) {
      const { publicKey, privateKey } = keys;
      const seed = privateKey.export({ format: 'raw-seed' });
      assert.equal(seed.length, 64);
      assert.equal(privateKey.export({ type: 'pkcs8', format: 'der' }).length, 86);
      assert(crypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' }).equals(privateKey));
      assert(crypto.createPrivateKey({ key: privateKey.export({ format: 'jwk' }), format: 'jwk' }).equals(privateKey));
      const { ciphertext, sharedKey } = crypto.encapsulate(publicKey);
      assert.deepEqual(crypto.decapsulate(privateKey, ciphertext), sharedKey);
      for (const cipher of ['aes-256-cbc', 'des-ede3-cbc']) {
        const encrypted = privateKey.export({ type: 'pkcs8', format: 'pem', cipher, passphrase: 'pw' });
        assert(crypto.createPrivateKey({ key: encrypted, passphrase: 'pw' }).equals(privateKey));
      }
    }
    for (const cipher of ['aes-256-cbc', 'des-ede3-cbc']) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768', {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher, passphrase: 'pw' },
      });
      const pub = crypto.createPublicKey(publicKey);
      const priv = crypto.createPrivateKey({ key: privateKey, passphrase: 'pw' });
      const { ciphertext, sharedKey } = crypto.encapsulate(pub);
      assert.deepEqual(crypto.decapsulate(priv, ciphertext), sharedKey);
    }
    const asyncEncoded = await generate('ml-kem-768', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'des-ede3-cbc', passphrase: 'pw' },
    });
    assert.equal(crypto.createPrivateKey({ key: asyncEncoded.privateKey, passphrase: 'pw' }).asymmetricKeyType, 'ml-kem-768');
    const subtle = crypto.webcrypto.subtle;
    const pair = await subtle.generateKey('ML-KEM-768', true, ['encapsulateBits', 'decapsulateBits']);
    assert.equal((await subtle.exportKey('pkcs8', pair.privateKey)).byteLength, 86);
    const encryptedSubtle = crypto.KeyObject.from(pair.privateKey).export({
      type: 'pkcs8', format: 'pem', cipher: 'des-ede3-cbc', passphrase: 'pw',
    });
    assert.equal(crypto.createPrivateKey({ key: encryptedSubtle, passphrase: 'pw' }).asymmetricKeyType, 'ml-kem-768');
    const { ciphertext, sharedKey } = await subtle.encapsulateBits('ML-KEM-768', pair.publicKey);
    assert.deepEqual(Buffer.from(await subtle.decapsulateBits('ML-KEM-768', pair.privateKey, ciphertext)),
      Buffer.from(sharedKey));
    console.log('generated ML-KEM contract passed');
  } else if (mode === 'retired') {
    for (const name of ['ml-kem-512', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
      assert.throws(() => crypto.generateKeyPairSync(name), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
    }
    for (const name of ['ML-KEM-512', 'ML-KEM-1024', 'ML-DSA-44']) {
      await assert.rejects(crypto.webcrypto.subtle.generateKey(name, true, ['encapsulateBits', 'decapsulateBits']),
        { name: 'NotSupportedError' });
    }
    console.log('retired PQC generators rejected');
  } else if (mode === 'deny-entropy') {
    process.env.NODE_TEST_DENY_MLKEM_ENTROPY = '1';
    assert.throws(() => crypto.generateKeyPairSync('ml-kem-768'));
    await assert.rejects(generate('ml-kem-768'));
    await assert.rejects(crypto.webcrypto.subtle.generateKey('ML-KEM-768', true, ['encapsulateBits', 'decapsulateBits']));
    delete process.env.NODE_TEST_DENY_MLKEM_ENTROPY;
    console.log('ML-KEM entropy failures surfaced');
  } else {
    throw new Error('unknown mode');
  }
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
