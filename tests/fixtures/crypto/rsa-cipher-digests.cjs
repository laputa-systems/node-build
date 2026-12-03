'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const key = crypto.createPrivateKey(fs.readFileSync(path.join(__dirname, '../test-key.pem')));
const publicKey = crypto.createPublicKey(key);
const message = Buffer.from('RSA digest interoperability');
const mode = process.argv[2];
const product = process.argv[3] === 'product';
const supported = ['sha1', 'SHA1', 'sha-1', 'dss1', 'DSS1', 'RSA-SHA1', 'RSA-SHA1-2', 'sha1WithRSAEncryption', 'ssl3-sha1', '1.3.14.3.2.26',
  'sha256', 'SHA-256', 'sha2-256', 'RSA-SHA256', '2.16.840.1.101.3.4.2.1',
  'sha384', 'SHA2-384', '2.16.840.1.101.3.4.2.2', 'sha512', '2.16.840.1.101.3.4.2.3',
  'sha3-256', 'RSA-SHA3-256', 'id-rsassa-pkcs1-v1_5-with-sha3-256', '2.16.840.1.101.3.4.2.8',
  'sha3-384', '2.16.840.1.101.3.4.2.9', 'sha3-512', '2.16.840.1.101.3.4.2.10'];
const cases = [{}, ...supported.flatMap((name) => [{ oaepHash: name }, { mgf1Hash: name }]),
  { oaepHash: 'sha3-256', mgf1Hash: 'sha512' }, { oaepHash: 'sha256', mgf1Hash: 'sha3-384' }];
function code(run) { try { run(); return 'ok'; } catch (error) { return error.code; } }
function properties(run) {
  try { run(); assert.fail('expected an error'); } catch (error) {
    const descriptors = Object.getOwnPropertyDescriptors(error);
    delete descriptors.stack;
    return Object.fromEntries(Object.entries(descriptors).map(([name, desc]) => [name, desc.value]));
  }
}
function der(tag, content) {
  let length = content.length;
  const bytes = [];
  while (length) { bytes.unshift(length & 255); length >>>= 8; }
  const prefix = content.length < 128 ? Buffer.from([content.length]) : Buffer.from([128 | bytes.length, ...bytes]);
  return Buffer.concat([Buffer.from([tag]), prefix, content]);
}
function unrestrictedPss() {
  const algorithm = Buffer.from('06092a864886f70d01010a', 'hex');
  const pkcs1 = key.export({ type: 'pkcs1', format: 'der' });
  const pkcs8 = der(0x30, Buffer.concat([Buffer.from('020100', 'hex'), der(0x30, algorithm), der(4, pkcs1)]));
  return crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}
function testErrors() {
  for (const field of ['oaepHash', 'mgf1Hash']) {
    for (const name of ['Dss1', 'dSs1', 'not-a-digest', '', 'null', '1.2.840.113549.1.1.11']) {
      assert.equal(code(() => crypto.publicEncrypt({ key: publicKey, [field]: name }, message)),
                   'ERR_OSSL_EVP_INVALID_DIGEST', `${field} ${name}`);
      assert.equal(code(() => crypto.privateDecrypt({ key, [field]: name }, Buffer.alloc(256))),
                   'ERR_OSSL_EVP_INVALID_DIGEST', `${field} ${name}`);
    }
    for (const name of ['md5', 'md4', 'RSA-MD4', 'md4WithRSAEncryption', '1.2.840.113549.2.4',
                         'mdc2', 'RSA-MDC2', 'whirlpool', '1.0.10118.3.0.55',
                         'sha224', 'RSA-SHA224', 'shake128', 'ripemd160']) {
      const options = { key: publicKey, [field]: name };
      const result = code(() => crypto.publicEncrypt(options, message));
      if (product) assert.equal(result, 'ERR_CRYPTO_UNSUPPORTED_OPERATION', `${field} ${name}`);
      else if (name === 'md4' || name === 'RSA-MD4' || name === 'md4WithRSAEncryption' ||
               name === '1.2.840.113549.2.4' || name === 'mdc2' || name === 'RSA-MDC2' ||
               name === 'whirlpool' || name === '1.0.10118.3.0.55')
        assert.equal(result, 'ERR_OSSL_EVP_UNSUPPORTED', `${field} ${name}`);
      else if (name === 'shake128')
        assert.equal(result, field === 'oaepHash' ? 'ERR_OSSL_RSA_INVALID_LENGTH' : 'ERR_OSSL_EVP_PROVIDER_ASYM_CIPHER_FAILURE');
      else assert.equal(result, 'ok', `${field} ${name}`);
      const decryptResult = code(() => crypto.privateDecrypt({ key, [field]: name }, Buffer.alloc(256)));
      if (product) assert.equal(decryptResult, 'ERR_CRYPTO_UNSUPPORTED_OPERATION', `decrypt ${field} ${name}`);
      else if (name === 'shake128') assert.equal(decryptResult, undefined);
      else if (['md4', 'RSA-MD4', 'md4WithRSAEncryption', '1.2.840.113549.2.4',
                'mdc2', 'RSA-MDC2', 'whirlpool', '1.0.10118.3.0.55'].includes(name))
        assert.equal(decryptResult, 'ERR_OSSL_EVP_UNSUPPORTED', `decrypt ${field} ${name}`);
      else assert.equal(decryptResult, 'ERR_OSSL_RSA_OAEP_DECODING_ERROR', `decrypt ${field} ${name}`);
    }
  }
  const large = properties(() => crypto.publicEncrypt(publicKey, Buffer.alloc(1000)));
  assert.deepEqual(large, { message: 'error:0200006E:rsa routines::data too large for key size',
                            library: 'rsa routines', reason: 'data too large for key size',
                            code: 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE' });
  const bad = properties(() => crypto.privateDecrypt(key, Buffer.alloc(256)));
  assert.deepEqual(bad, { message: 'error:02000079:rsa routines::oaep decoding error',
                          library: 'rsa routines', reason: 'oaep decoding error',
                          code: 'ERR_OSSL_RSA_OAEP_DECODING_ERROR' });
  const overlong = properties(() => crypto.privateEncrypt(key, Buffer.alloc(1000)));
  assert.deepEqual(overlong, { message: 'error:0200006E:rsa routines::data too large for key size',
    opensslErrorStack: ['error:030000EA:digital envelope routines::provider signature failure',
                        'error:1C880004:Provider routines::RSA lib'],
    library: 'rsa routines', reason: 'data too large for key size',
    code: 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE' });
  const generated = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const generatedOptions = { oaepHash: 'sha3-256', mgf1Hash: 'sha512' };
  const encrypted = crypto.publicEncrypt({ key: generated.publicKey, ...generatedOptions }, message);
  assert.deepEqual(crypto.privateDecrypt({ key: generated.privateKey, ...generatedOptions }, encrypted), message);
  assert.equal(code(() => crypto.publicDecrypt(generated.publicKey, Buffer.alloc(256))),
               'ERR_OSSL_RSA_BLOCK_TYPE_IS_NOT_01');
  assert.equal(code(() => crypto.privateEncrypt({ key: generated.privateKey, oaepHash: 'sha256' }, message)),
               'ERR_OSSL_EVP_INVALID_OPERATION');
  const sig = crypto.privateEncrypt(key, message);
  assert.deepEqual(crypto.publicDecrypt(publicKey, sig), message);
  for (const [field, expected] of [['oaepHash', 'ERR_OSSL_EVP_INVALID_OPERATION'],
                                    ['mgf1Hash', 'ERR_OSSL_INVALID_MGF1_MD']]) {
    for (const name of ['sha256', 'md5', 'sha224']) {
      assert.equal(code(() => crypto.publicDecrypt({ key: publicKey, [field]: name }, sig)), expected);
      assert.equal(code(() => crypto.privateEncrypt({ key, [field]: name }, message)), expected);
    }
  }
  const pssKey = unrestrictedPss();
  const pssPublic = crypto.createPublicKey(pssKey);
  for (const [op, pss, stockError, productError] of [
    ['privateEncrypt', pssKey, 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE', 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE'],
    ['publicDecrypt', pssPublic, 'ERR_OSSL_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE', 'ERR_OSSL_RSA_INVALID_PADDING'],
  ]) {
    for (const options of [{}, { oaepHash: 'sha256' }, { mgf1Hash: 'sha256' }])
      assert.equal(code(() => crypto[op]({ key: pss, ...options }, Buffer.alloc(1))),
                   product ? productError : stockError);
    assert.equal(code(() => crypto[op]({ key: pss, oaepHash: 'Dss1' }, Buffer.alloc(1))),
                 'ERR_OSSL_EVP_INVALID_DIGEST');
  }
  const pssOverlong = properties(() => crypto.privateEncrypt(pssKey, Buffer.alloc(1000)));
  if (product) {
    assert.deepEqual(pssOverlong, { message: 'error:0200006E:rsa routines::data too large for key size',
      library: 'rsa routines', reason: 'data too large for key size', code: 'ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE' });
  } else {
    assert.equal(pssOverlong.code, 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE');
    assert.equal(pssOverlong.opensslErrorStack, undefined);
  }
  for (const size of ['3072-65', '3073-65']) {
    const rsa = crypto.createPublicKey(crypto.createPrivateKey(
      fs.readFileSync(path.join(__dirname, `rsa-tls-${size}-key.pem`))));
    const pss = { key: rsa, padding: crypto.constants.RSA_PKCS1_PSS_PADDING };
    assert.deepEqual(properties(() => crypto.publicEncrypt(pss, message)),
                     { message: 'error:00000000:lib(0)::reason(0)' });
    assert.equal(code(() => crypto.publicEncrypt({ ...pss, oaepHash: 'Dss1' }, message)),
                 'ERR_OSSL_EVP_INVALID_DIGEST');
    if (size === '3073-65') {
      for (const field of ['oaepHash', 'mgf1Hash']) {
        for (const name of ['sha224', 'md5'])
          assert.equal(code(() => crypto.publicEncrypt({ key: rsa, [field]: name }, message)), 'ERR_OSSL_RSA_BAD_E_VALUE');
        assert.equal(code(() => crypto.publicEncrypt({ key: rsa, [field]: 'md4' }, message)),
                     product ? 'ERR_OSSL_RSA_BAD_E_VALUE' : 'ERR_OSSL_EVP_UNSUPPORTED');
        assert.equal(code(() => crypto.publicEncrypt({ key: rsa, [field]: 'shake128' }, message)),
                     product ? 'ERR_OSSL_RSA_BAD_E_VALUE' :
                       field === 'oaepHash' ? 'ERR_OSSL_RSA_INVALID_LENGTH' : 'ERR_OSSL_EVP_PROVIDER_ASYM_CIPHER_FAILURE');
      }
    }
  }
}
if (mode === 'produce') {
  testErrors();
  const out = cases.map((options) => crypto.publicEncrypt({ key: publicKey, ...options }, message).toString('base64'));
  process.stdout.write(JSON.stringify(out));
} else if (mode === 'verify') {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  assert.equal(input.length, cases.length);
  for (let i = 0; i < cases.length; i++)
    assert.deepEqual(crypto.privateDecrypt({ key, ...cases[i] }, Buffer.from(input[i], 'base64')), message);
  testErrors();
  console.log('RSA cipher digest interoperability passed');
} else {
  throw new Error('unknown mode');
}
