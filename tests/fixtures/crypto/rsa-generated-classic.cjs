'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const message = Buffer.from('generated classic RSA');
const mode = process.argv[2];

if (mode === 'produce') {
  const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const signature = crypto.privateEncrypt(keys.privateKey, message);
  console.log(JSON.stringify({
    publicKey: keys.publicKey.export({ type: 'spki', format: 'pem' }),
    signature: signature.toString('base64'),
  }));
} else if (mode === 'verify') {
  const input = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
  assert.deepEqual(crypto.publicDecrypt(input.publicKey, Buffer.from(input.signature, 'base64')), message);
} else if (mode === 'local') {
  const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const signature = crypto.privateEncrypt(keys.privateKey, message);
  assert.deepEqual(crypto.publicDecrypt(keys.publicKey, signature), message);
  const raw = Buffer.alloc(256);
  raw[255] = 42;
  const options = { padding: crypto.constants.RSA_NO_PADDING };
  assert.deepEqual(crypto.publicDecrypt({ ...options, key: keys.publicKey },
    crypto.privateEncrypt({ ...options, key: keys.privateKey }, raw)), raw);
  assert.deepEqual(crypto.privateDecrypt({ ...options, key: keys.privateKey },
    crypto.publicEncrypt({ ...options, key: keys.publicKey }, raw)), raw);
  for (const operation of ['privateEncrypt', 'publicDecrypt']) {
    const key = operation === 'privateEncrypt' ? keys.privateKey : keys.publicKey;
    assert.throws(() => crypto[operation]({ key, padding: 12345 }, message), {
      code: 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE',
      message: 'error:1C8000A5:Provider routines::illegal or unsupported padding mode',
    });
  }
  const pss = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048 });
  assert.throws(() => crypto.privateEncrypt(pss.privateKey, message), {
    code: 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE',
  });
  assert.throws(() => crypto.publicDecrypt(pss.publicKey, message), {
    code: 'ERR_OSSL_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE',
  });
  assert.throws(() => crypto.privateEncrypt(keys.privateKey, Buffer.alloc(246)), {
    code: 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE',
  });
  for (const [input, code, message] of [
    [Buffer.alloc(0), 'ERR_OSSL_RSA_BLOCK_TYPE_IS_NOT_01', 'error:0200006A:rsa routines::block type is not 01'],
    [Buffer.alloc(256), 'ERR_OSSL_RSA_BLOCK_TYPE_IS_NOT_01', 'error:0200006A:rsa routines::block type is not 01'],
    [Buffer.alloc(257), 'ERR_OSSL_RSA_DATA_GREATER_THAN_MOD_LEN', 'error:0200006C:rsa routines::data greater than mod len'],
    [Buffer.alloc(256, 255), 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_MODULUS', 'error:02000084:rsa routines::data too large for modulus'],
  ]) {
    assert.throws(() => crypto.publicDecrypt(keys.publicKey, input), { code, message });
  }
} else if (mode === 'wrong-key') {
  for (const [type, options, code] of [
    ['ec', { namedCurve: 'prime256v1' }, 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE'],
    ['ed25519', {}, 'ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS'],
  ]) {
    const keys = crypto.generateKeyPairSync(type, options);
    assert.throws(() => crypto.privateEncrypt(keys.privateKey, message), { code });
    assert.throws(() => crypto.publicDecrypt(keys.publicKey, message), { code });
  }
} else {
  throw new Error('unknown mode');
}
