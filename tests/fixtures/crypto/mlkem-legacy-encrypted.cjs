'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const mode = process.argv[2];

if (mode === 'produce') {
  const cases = [];
  for (const suffix of ['private_seed_only', 'private_priv_only']) {
    const fixture = fs.readFileSync(path.join(__dirname, 'mlkem', `ml_kem_768_${suffix}.pem`));
    const key = crypto.createPrivateKey(fixture);
    for (const format of ['pem', 'der']) {
      const encrypted = key.export({ type: 'pkcs8', format, cipher: 'des-ede3-cbc', passphrase: 'pw' });
      cases.push({ suffix, format, encrypted: Buffer.from(encrypted).toString('base64'),
        plain: key.export({ type: 'pkcs8', format: 'der' }).toString('base64') });
    }
  }
  console.log(JSON.stringify(cases));
} else if (mode === 'produce-retired') {
  const cases = [];
  for (const type of ['ml-kem-512', 'ml-kem-1024', 'ml-dsa-44', 'rsa']) {
    const options = type === 'rsa' ? { modulusLength: 2048 } : {};
    const key = crypto.generateKeyPairSync(type, options).privateKey;
    const encrypted = key.export({ type: 'pkcs8', format: 'der', cipher: 'des-ede3-cbc', passphrase: 'pw' });
    cases.push({ type, encrypted: encrypted.toString('base64') });
  }
  console.log(JSON.stringify(cases));
} else if (mode === 'reject-retired') {
  const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
  for (const { encrypted } of cases) {
    assert.throws(() => crypto.createPrivateKey({ key: Buffer.from(encrypted, 'base64'),
      format: 'der', type: 'pkcs8', passphrase: 'pw' }), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
  }
  console.log('other legacy-encrypted keys rejected');
} else if (mode === 'diagnostics') {
  const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
  const results = [];
  for (const { suffix, format, encrypted } of cases) {
    if (suffix !== 'private_seed_only') continue;
    for (const method of ['createPrivateKey', 'createPublicKey']) {
      for (const passphrase of ['wrong', undefined]) {
        try {
          const options = { key: Buffer.from(encrypted, 'base64'), format, type: 'pkcs8' };
          if (passphrase !== undefined) options.passphrase = passphrase;
          crypto[method](options);
          results.push([format, method, passphrase ?? 'missing', 'ok']);
        } catch (error) {
          results.push([format, method, passphrase ?? 'missing', error.name, error.code, error.message]);
        }
      }
    }
  }
  console.log(JSON.stringify(results));
} else if (mode === 'consume') {
  const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
  for (const { suffix, format, encrypted, plain } of cases) {
    const bytes = Buffer.from(encrypted, 'base64');
    const key = crypto.createPrivateKey({ key: bytes, format, type: 'pkcs8', passphrase: 'pw' });
    assert.equal(key.asymmetricKeyType, 'ml-kem-768');
    assert.deepEqual(key.export({ type: 'pkcs8', format: 'der' }), Buffer.from(plain, 'base64'));
    const publicKey = crypto.createPublicKey({ key: bytes, format, type: 'pkcs8', passphrase: 'pw' });
    const { ciphertext, sharedKey } = crypto.encapsulate(publicKey);
    assert.deepEqual(crypto.decapsulate(key, ciphertext), sharedKey);
    if (suffix === 'private_seed_only') assert.equal(key.export({ format: 'raw-seed' }).length, 64);
    else assert.throws(() => key.export({ format: 'raw-seed' }));
    const reencrypted = key.export({ type: 'pkcs8', format, cipher: 'aes-256-cbc', passphrase: 'new' });
    assert(crypto.createPrivateKey({ key: reencrypted, format, type: 'pkcs8', passphrase: 'new' }).equals(key));
    assert.throws(() => crypto.createPrivateKey({ key: bytes, format, type: 'pkcs8', passphrase: 'wrong' }));
  }
  console.log('legacy-encrypted ML-KEM import passed');
} else {
  throw new Error('unknown mode');
}
