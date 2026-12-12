'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const pairs = {
  ec: crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }),
  x25519: crypto.generateKeyPairSync('x25519'),
  ed25519: crypto.generateKeyPairSync('ed25519'),
};
const keyObject = (key) => key;
const pkcs8 = (key) => key.export({ type: 'pkcs8', format: 'pem' });
const spki = (key) => key.export({ type: 'spki', format: 'pem' });
const encodings = process.argv[2] === 'key-objects' ? [[keyObject, keyObject]] :
  [[pkcs8, spki], [pkcs8, keyObject], [keyObject, spki], [keyObject, keyObject]];
let pending = 0;
for (const [privateType, publicType] of [['ec', 'x25519'], ['x25519', 'ec'], ['ec', 'ed25519'],
                                         ['ed25519', 'ed25519']]) {
  const expected = {
    code: 'ERR_CRYPTO_INCOMPATIBLE_KEY',
    message: `Incompatible key types for Diffie-Hellman: ${privateType} and ${publicType}`,
  };
  for (const [privateEncoding, publicEncoding] of encodings) {
    const options = {
      privateKey: privateEncoding(pairs[privateType].privateKey),
      publicKey: publicEncoding(pairs[publicType].publicKey),
    };
    assert.throws(() => crypto.diffieHellman(options), expected);
    pending++;
    const callback = (error) => {
      assert.equal(error.code, expected.code);
      assert.equal(error.message, expected.message);
      pending--;
    };
    try {
      crypto.diffieHellman(options, callback);
    } catch (error) {
      callback(error);
    }
  }
}
process.on('exit', () => {
  assert.equal(pending, 0);
  process.stdout.write('ok\n');
});
