'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const types = ['ed448', 'x448', 'ml-kem-512', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87',
  ...['sha2', 'shake'].flatMap((hash) => ['128f', '128s', '192f', '192s', '256f', '256s']
    .map((size) => `slh-dsa-${hash}-${size}`))];
if (process.env.GENERATE_KEYS === '1') {
  const keys = {};
  for (const type of types) {
    const pair = crypto.generateKeyPairSync(type);
    keys[type] = { public: pair.publicKey.export({ format: 'jwk' }),
      private: pair.privateKey.export({ format: 'jwk' }) };
  }
  console.log(JSON.stringify(keys));
} else {
  const keys = JSON.parse(fs.readFileSync(0, 'utf8'));
  const results = {};
  for (const type of types) {
    {
      const privateKey = { ...keys[type].private };
      const field = privateKey.kty === 'AKP' ? 'pub' : 'x';
      const publicBytes = Buffer.from(privateKey[field], 'base64url');
      publicBytes[0] ^= 1;
      privateKey[field] = publicBytes.toString('base64url');
      try {
        crypto.createPrivateKey({ key: privateKey, format: 'jwk' });
        results[`${type}-mismatch`] = 'accepted';
      } catch (error) {
        results[`${type}-mismatch`] = { code: error.code, message: error.message };
      }
    }
    for (const kind of ['public', 'private']) {
      try {
        const create = kind === 'public' ? crypto.createPublicKey : crypto.createPrivateKey;
        create({ key: keys[type][kind], format: 'jwk' });
        results[`${type}-${kind}`] = 'accepted';
      } catch (error) {
        results[`${type}-${kind}`] = { code: error.code, message: error.message };
      }
    }
  }
  console.log(JSON.stringify(results));
}
