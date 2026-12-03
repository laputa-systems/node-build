'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const product = process.argv[2] === 'product';
const read = (name) => fs.readFileSync(path.join(__dirname, name));
const message = Buffer.from('public boundary');
const code = (run) => { try { run(); return 'ok'; } catch (error) { return error.code; } };
function assertRsaError(run, reason, errorCode, number, recover = false) {
  let error;
  try { run(); } catch (caught) { error = caught; }
  assert.ok(error instanceof Error);
  assert.equal(error.name, 'Error');
  assert.equal(Object.getPrototypeOf(error), Error.prototype);
  const properties = Object.getOwnPropertyDescriptors(error);
  assert.equal(typeof error.stack, 'string');
  assert.equal(typeof properties.stack.get, 'function');
  assert.equal(typeof properties.stack.set, 'function');
  assert.equal(properties.stack.enumerable, false);
  assert.equal(properties.stack.configurable, true);
  delete properties.stack;
  const data = (value, enumerable) => ({ value, writable: true, enumerable, configurable: true });
  const stack = recover ? { opensslErrorStack: data([
    'error:030000EA:digital envelope routines::provider signature failure',
    'error:1C880004:Provider routines::RSA lib',
  ], true) } : {};
  assert.deepEqual(properties, {
    message: data(`error:020000${number}:rsa routines::${reason}`, false),
    ...stack,
    library: data('rsa routines', true),
    reason: data(reason, true),
    code: data(errorCode, true),
  });
  if (recover) {
    assert.deepEqual(Object.getOwnPropertyDescriptors(properties.opensslErrorStack.value), {
      0: data('error:030000EA:digital envelope routines::provider signature failure', true),
      1: data('error:1C880004:Provider routines::RSA lib', true),
      length: { value: 2, writable: true, enumerable: false, configurable: false },
    });
  }
}


function assertProviderError(run, reason, errorCode, number) {
  let error;
  try { run(); } catch (caught) { error = caught; }
  assert.ok(error instanceof Error);
  assert.equal(error.name, 'Error');
  assert.equal(Object.getPrototypeOf(error), Error.prototype);
  const properties = Object.getOwnPropertyDescriptors(error);
  assert.equal(typeof error.stack, 'string');
  assert.equal(typeof properties.stack.get, 'function');
  assert.equal(typeof properties.stack.set, 'function');
  assert.equal(properties.stack.enumerable, false);
  assert.equal(properties.stack.configurable, true);
  delete properties.stack;
  const data = (value, enumerable) => ({ value, writable: true, enumerable, configurable: true });
  assert.deepEqual(properties, {
    message: data(`error:1C8000${number}:Provider routines::${reason}`, false),
    library: data('Provider routines', true),
    reason: data(reason, true),
    code: data(errorCode, true),
  });
}

function der(tag, content) {
  let length = content.length;
  const bytes = [];
  while (length > 0) { bytes.unshift(length & 255); length >>>= 8; }
  const prefix = content.length < 128 ? Buffer.from([content.length]) : Buffer.from([128 | bytes.length, ...bytes]);
  return Buffer.concat([Buffer.from([tag]), prefix, content]);
}
function privateDerForRestrictedPss(key) {
  const der = key.export({ type: 'pkcs8', format: 'der' });
  const oid = Buffer.from('06092a864886f70d010101', 'hex');
  const offset = der.indexOf(oid);
  assert.notEqual(offset, -1);
  der[offset + oid.length - 1] = 10;
  der[offset + oid.length] = 0x30;
  return der;
}
function unrestrictedPss(key) {
  const oid = Buffer.from('06092a864886f70d01010a', 'hex');
  const pkcs1 = key.export({ type: 'pkcs1', format: 'der' });
  const pkcs8 = der(0x30, Buffer.concat([Buffer.from('020100', 'hex'), der(0x30, oid), der(4, pkcs1)]));
  return crypto.createPrivateKey({ key: pkcs8, type: 'pkcs8', format: 'der' });
}


(async () => {
  for (const size of ['3072-65', '3073-65', '3074-64', '3074-65']) {
    const rejected = size === '3073-65' || size === '3074-65';
    const key = crypto.createPrivateKey(read(`rsa-tls-${size}-key.pem`));
    const publicKey = crypto.createPublicKey(key);
    const certificate = new crypto.X509Certificate(read(`rsa-tls-${size}-cert.pem`));
    const width = Math.ceil(key.asymmetricKeyDetails.modulusLength / 8);
    assert.equal(key.asymmetricKeyDetails.modulusLength, Number(size.split('-')[0]));
    assert.deepEqual(crypto.privateDecrypt({ key, oaepHash: 'sha256' }, read(`rsa-tls-${size}-oaep.bin`)), message);
    for (const padding of [crypto.constants.RSA_PKCS1_PADDING, crypto.constants.RSA_PKCS1_PSS_PADDING]) {
      const options = { key, padding, saltLength: 32 };
      const signature = crypto.sign('sha256', message, options);
      assert.equal(crypto.verify('sha256', message, { key: publicKey, padding, saltLength: 32 }, signature), !rejected);
    }
    assert.equal(certificate.verify(publicKey), !rejected);
    const pssKey = unrestrictedPss(key);
    const pssPublic = crypto.createPublicKey(pssKey);
    const pssSignature = crypto.sign('sha256', message, { key: pssKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
    assert.equal(crypto.verify('sha256', message, { key: pssPublic, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, pssSignature), !rejected);
    const restricted = Buffer.from(privateDerForRestrictedPss(key));
    assert.equal(code(() => crypto.verify('sha256', message, crypto.createPublicKey(crypto.createPrivateKey({ key: restricted, type: 'pkcs8', format: 'der' })), Buffer.alloc(width))), 'ERR_OSSL_DIGEST_NOT_ALLOWED');
    for (const [name, padding] of [['oaep', crypto.constants.RSA_PKCS1_OAEP_PADDING],
                                    ['pkcs1', crypto.constants.RSA_PKCS1_PADDING],
                                    ['raw', crypto.constants.RSA_NO_PADDING]]) {
      const data = name === 'raw' ? Buffer.alloc(width, 1) : message;
      const actual = code(() => crypto.publicEncrypt({ key: publicKey, padding }, data));
      const expected = rejected ? 'ERR_OSSL_RSA_BAD_E_VALUE' :
        product && name !== 'oaep' ? 'ERR_CRYPTO_UNSUPPORTED_OPERATION' : 'ok';
      assert.equal(actual, expected, `${size} encrypt ${name}`);
      if (rejected)
        assertRsaError(() => crypto.publicEncrypt({ key: publicKey, padding }, data),
                       'bad e value', 'ERR_OSSL_RSA_BAD_E_VALUE', '65');
      for (const option of ['oaepHash', 'mgf1Hash']) {
        const invalid = code(() => crypto.publicEncrypt({ key: publicKey, padding, [option]: 'not-a-digest' }, data));
        const expectedInvalid = product && !rejected && name === 'pkcs1'
          ? 'ERR_CRYPTO_UNSUPPORTED_OPERATION' : 'ERR_OSSL_EVP_INVALID_DIGEST';
        assert.equal(invalid, expectedInvalid, `${size} encrypt ${name} invalid ${option}`);
      }
    }
    for (const [name, padding] of [['oaep', crypto.constants.RSA_PKCS1_OAEP_PADDING],
                                    ['pkcs1', crypto.constants.RSA_PKCS1_PADDING]]) {
      for (const option of ['oaepHash', 'mgf1Hash']) {
        const invalid = code(() => crypto.privateDecrypt({ key, padding, [option]: 'not-a-digest' }, Buffer.alloc(1)));
        const expectedInvalid = product && name === 'pkcs1'
          ? 'ERR_CRYPTO_UNSUPPORTED_OPERATION' : 'ERR_OSSL_EVP_INVALID_DIGEST';
        assert.equal(invalid, expectedInvalid, `${size} decrypt ${name} invalid ${option}`);
      }
    }
    for (const padding of [crypto.constants.RSA_PKCS1_OAEP_PADDING,
                           crypto.constants.RSA_PKCS1_PSS_PADDING,
                           crypto.constants.RSA_SSLV23_PADDING, 99,
                           crypto.constants.RSA_X931_PADDING]) {
      const x931 = padding === crypto.constants.RSA_X931_PADDING;
      assertProviderError(() => crypto.publicDecrypt({ key: publicKey, padding }, Buffer.alloc(width)),
                          x931 ? 'invalid x931 digest' : 'illegal or unsupported padding mode',
                          x931 ? 'ERR_OSSL_INVALID_X931_DIGEST' : 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE',
                          x931 ? 'AA' : 'A5');
      for (const option of ['oaepHash', 'mgf1Hash'])
        assert.equal(code(() => crypto.publicDecrypt({ key: publicKey, padding, [option]: 'not-a-digest' }, Buffer.alloc(width))),
                     'ERR_OSSL_EVP_INVALID_DIGEST', `${size} recover invalid ${option}`);
    }
    const signature = crypto.privateEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, message);
    assert.equal(code(() => crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, signature)),
                 rejected ? 'ERR_OSSL_RSA_BAD_E_VALUE' : 'ok', `${size} recover pkcs1`);
    assert.equal(code(() => crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, read(`rsa-tls-${size}-raw.bin`))),
                 rejected ? 'ERR_OSSL_RSA_BAD_E_VALUE' : product ? 'ERR_CRYPTO_UNSUPPORTED_OPERATION' : 'ok', `${size} recover raw`);
    if (rejected) {
      assertRsaError(() => crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, signature),
                     'bad e value', 'ERR_OSSL_RSA_BAD_E_VALUE', '65', true);
      assertRsaError(() => crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, read(`rsa-tls-${size}-raw.bin`)),
                     'bad e value', 'ERR_OSSL_RSA_BAD_E_VALUE', '65', true);
    }
    const privateDer = key.export({ type: 'pkcs8', format: 'der' });
    const publicDer = publicKey.export({ type: 'spki', format: 'der' });
    for (const name of ['RSASSA-PKCS1-v1_5', 'RSA-PSS']) {
      const algorithm = { name, hash: 'SHA-256' };
      const privateKey = await crypto.webcrypto.subtle.importKey('pkcs8', privateDer, algorithm, false, ['sign']);
      const verifyingKey = await crypto.webcrypto.subtle.importKey('spki', publicDer, algorithm, false, ['verify']);
      const operation = name === 'RSA-PSS' ? { name, saltLength: 32 } : name;
      const value = await crypto.webcrypto.subtle.sign(operation, privateKey, message);
      assert.equal(await crypto.webcrypto.subtle.verify(operation, verifyingKey, value, message), !rejected, `${size} ${name}`);
    }
    const algorithm = { name: 'RSA-OAEP', hash: 'SHA-256' };
    const decryptingKey = await crypto.webcrypto.subtle.importKey('pkcs8', privateDer, algorithm, false, ['decrypt']);
    const encryptingKey = await crypto.webcrypto.subtle.importKey('spki', publicDer, algorithm, false, ['encrypt']);
    assert.deepEqual(Buffer.from(await crypto.webcrypto.subtle.decrypt(algorithm, decryptingKey, read(`rsa-tls-${size}-oaep.bin`))), message);
    if (rejected) await assert.rejects(crypto.webcrypto.subtle.encrypt(algorithm, encryptingKey, message), { name: 'OperationError' });
    else assert.equal((await crypto.webcrypto.subtle.encrypt(algorithm, encryptingKey, message)).byteLength, width);
  }
  const modulus = Buffer.alloc(2049);
  modulus[0] = 1;
  modulus[modulus.length - 1] = 1;
  const oversized = { key: { kty: 'RSA', n: modulus.toString('base64url'), e: 'AQAB' }, format: 'jwk' };
  if (product) {
    assert.throws(() => crypto.createPublicKey(oversized), { code: 'ERR_CRYPTO_INVALID_JWK' });
  } else {
    const key = crypto.createPublicKey(oversized);
    assertRsaError(() => crypto.publicEncrypt(key, message), 'modulus too large',
                   'ERR_OSSL_RSA_MODULUS_TOO_LARGE', '69');
    assertRsaError(() => crypto.publicDecrypt(key, Buffer.alloc(2049)), 'modulus too large',
                   'ERR_OSSL_RSA_MODULUS_TOO_LARGE', '69', true);
  }
  console.log('RSA public operation boundaries passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
