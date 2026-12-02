'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const fixture = (name) => fs.readFileSync(path.join(__dirname, name));
const keys = ['stock-pss-mgf384', 'stock-pss-mgf1-sha1'].map((name) => ({
  privateKey: crypto.createPrivateKey({ key: fixture(`${name}.pk8`), format: 'der', type: 'pkcs8' }),
  publicKey: crypto.createPublicKey({ key: fixture(`${name}.spki`), format: 'der', type: 'spki' }),
  message: fixture(`${name}.msg`),
}));
const cases = [[null, undefined], ['sha256', undefined], ['sha256', 32], ['sha256', 48]];
if (process.argv[2] === 'produce') {
  const signatures = keys.map(({ privateKey, message }) => cases.map(([digest, saltLength]) =>
    crypto.sign(digest, message, { key: privateKey, saltLength }).toString('base64')));
  process.stdout.write(JSON.stringify(signatures));
} else if (process.argv[2] === 'verify') {
  const signatures = JSON.parse(fs.readFileSync(0, 'utf8'));
  assert.equal(signatures.length, keys.length);
  keys.forEach(({ publicKey, message }, keyIndex) => {
    assert.equal(signatures[keyIndex].length, cases.length);
    cases.forEach(([digest, saltLength], caseIndex) => {
      assert(crypto.verify(digest, message, { key: publicKey, saltLength }, Buffer.from(signatures[keyIndex][caseIndex], 'base64')));
    });
  });
  process.stdout.write('PSS cross-provider signatures passed\n');
} else {
  throw new Error('expected produce or verify');
}
