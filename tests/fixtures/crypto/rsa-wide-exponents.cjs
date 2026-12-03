'use strict';
const assert = require('assert');
const crypto = require('crypto');
const keys = require('./rsa-wide-exponents.json');
const mode = process.argv[2] || 'produce';
const input = mode === 'verify' ? JSON.parse(require('fs').readFileSync(0, 'utf8')) : null;
const expectedExponent = (jwk) => BigInt('0x' + Buffer.from(jwk.e, 'base64url').toString('hex'));
(async () => {
  const records = [];
  for (const [index, jwk] of keys.entries()) {
    const privateKey = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
    const publicKey = crypto.createPublicKey(privateKey);
    assert.strictEqual(privateKey.asymmetricKeyDetails.publicExponent, expectedExponent(jwk));
    assert.strictEqual(publicKey.asymmetricKeyDetails.publicExponent, expectedExponent(jwk));
    assert.strictEqual(privateKey.export({ format: 'jwk' }).e, jwk.e);
    assert.strictEqual(publicKey.export({ format: 'jwk' }).e, jwk.e);
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' });
    assert.strictEqual(crypto.createPublicKey({ key: spki, type: 'spki', format: 'der' }).asymmetricKeyDetails.publicExponent, expectedExponent(jwk));
    assert.strictEqual(crypto.createPrivateKey({ key: pkcs8, type: 'pkcs8', format: 'der' }).asymmetricKeyDetails.publicExponent, expectedExponent(jwk));
    for (const [name, pubUsage, privateUsage] of [
      ['RSA-OAEP', 'encrypt', 'decrypt'], ['RSASSA-PKCS1-v1_5', 'verify', 'sign'], ['RSA-PSS', 'verify', 'sign'],
    ]) for (const [format, data, usage] of [
      ['jwk', publicKey.export({format:'jwk'}), [pubUsage]], ['jwk', jwk, [privateUsage]],
      ['spki', spki, [pubUsage]], ['pkcs8', pkcs8, [privateUsage]],
    ]) {
      const key = await crypto.subtle.importKey(format, data, { name, hash: 'SHA-256' }, true, usage);
      assert.strictEqual(BigInt('0x' + Buffer.from(key.algorithm.publicExponent).toString('hex')), expectedExponent(jwk));
      const output = await crypto.subtle.exportKey(format, key);
      if (format === 'jwk') assert.strictEqual(output.e, jwk.e);
      else assert.deepStrictEqual(Buffer.from(output), data);
    }
    const message = Buffer.from(`wide exponent ${index}`);
    const signature = crypto.sign('sha256', message, privateKey);
    assert(crypto.verify('sha256', message, publicKey, signature));
    const pssOptions = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 0 };
    const pss = crypto.sign('sha256', message, { key: privateKey, ...pssOptions });
    assert(crypto.verify('sha256', message, { key: publicKey, ...pssOptions }, pss));
    const encrypted = input ? Buffer.from(input[index].encrypted, 'base64') :
      crypto.publicEncrypt({ key: publicKey, oaepHash:'sha256', oaepLabel:Buffer.from('label') }, message);
    assert.deepStrictEqual(crypto.privateDecrypt({ key: privateKey, oaepHash:'sha256', oaepLabel:Buffer.from('label') }, encrypted), message);
    if (input) {
      assert.deepStrictEqual(signature, Buffer.from(input[index].signature, 'base64'));
      assert.deepStrictEqual(pss, Buffer.from(input[index].pss, 'base64'));
    }
    records.push({ signature:signature.toString('base64'), pss:pss.toString('base64'), encrypted:encrypted.toString('base64') });
  }
  const fs = require('fs');
  const path = require('path');
  const restrictedPrivateDer = fs.readFileSync(path.join(__dirname, 'rsa-wide-exponent-pss.pk8'));
  const restrictedPublicDer = fs.readFileSync(path.join(__dirname, 'rsa-wide-exponent-pss.spki'));
  const restrictedPrivate = crypto.createPrivateKey({ key: restrictedPrivateDer, format:'der', type:'pkcs8' });
  const restrictedPublic = crypto.createPublicKey({ key: restrictedPublicDer, format:'der', type:'spki' });
  assert.strictEqual(restrictedPrivate.asymmetricKeyDetails.publicExponent, expectedExponent(keys[2]));
  assert.strictEqual(restrictedPrivate.asymmetricKeyDetails.mgf1HashAlgorithm, 'sha384');
  assert.strictEqual(restrictedPrivate.asymmetricKeyDetails.saltLength, 32);
  assert.deepStrictEqual(restrictedPrivate.export({format:'der', type:'pkcs8'}), restrictedPrivateDer);
  assert.deepStrictEqual(restrictedPublic.export({format:'der', type:'spki'}), restrictedPublicDer);
  assert.throws(() => crypto.sign('sha384', Buffer.from('restricted'), restrictedPrivate));
  assert.throws(() => crypto.publicEncrypt(restrictedPublic, Buffer.from('restricted')));
  const restrictedMessage = Buffer.from('restricted');
  const restrictedSignature = input ? Buffer.from(input[keys.length].restricted, 'base64') :
    crypto.sign('sha256', restrictedMessage, restrictedPrivate);
  assert(crypto.verify('sha256', restrictedMessage, restrictedPublic, restrictedSignature));
  records.push({ restricted: restrictedSignature.toString('base64') });
  const modulus = Buffer.alloc(1024);
  modulus[0] = 0x80;
  modulus[modulus.length - 1] = 3;
  const exponent = Buffer.from(modulus);
  exponent[exponent.length - 1] = 1;
  const maximum = { kty: 'RSA', n: modulus.toString('base64url'), e: exponent.toString('base64url') };
  const maximumKey = crypto.createPublicKey({ key: maximum, format: 'jwk' });
  assert.strictEqual(maximumKey.asymmetricKeyDetails.modulusLength, 8192);
  assert.strictEqual(maximumKey.asymmetricKeyDetails.publicExponent, expectedExponent(maximum));
  assert.deepStrictEqual(maximumKey.export({format:'jwk'}), maximum);
  const maximumSpki = maximumKey.export({format:'der', type:'spki'});
  assert.deepStrictEqual(crypto.createPublicKey({key:maximumSpki,format:'der',type:'spki'}).export({format:'jwk'}), maximum);
  if (mode === 'produce') console.log(JSON.stringify(records));
  else console.log('wide exponent interoperability passed');
})().catch((error) => { console.error(error); process.exitCode = 1; });
