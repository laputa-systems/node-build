'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const [kind, cipher, format] = process.argv.slice(2);
const privateKey = kind === 'ec' ?
  crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey : kind === 'rsa' ?
    crypto.createPrivateKey({ key: fs.readFileSync(path.join(__dirname, '..', 'oaep-rsa-private.der')),
                              format: 'der', type: 'pkcs1' }) :
    kind === 'mlkem' ?
      crypto.createPrivateKey(fs.readFileSync(path.join(__dirname, 'mlkem/ml_kem_768_private.pem'))) :
      crypto.generateKeyPairSync(kind).privateKey;
try {
  const value = privateKey.export({ type: 'pkcs8', format, cipher, passphrase: 'fixture' });
  console.log(JSON.stringify({ returned: value === undefined ? 'undefined' : typeof value,
                               length: value?.length }));
} catch (error) {
  console.log(JSON.stringify({ code: error.code, message: error.message }));
}
