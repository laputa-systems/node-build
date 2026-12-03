'use strict';
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const results = {};
const capture = (label, fn) => {
  try { results[label] = fn(); }
  catch (error) { results[label] = { code: error.code, message: error.message }; }
};
for (const type of ['ed25519', 'x25519', 'ml-kem-768']) {
  const seed = Buffer.from(Array.from({ length: type === 'ml-kem-768' ? 64 : 32 }, (_, i) => i));
  const prefix = type === 'ml-kem-768' ? '3054020100300b060960864801650304040204428040' :
    type === 'ed25519' ? '302e020100300506032b657004220420' : '302e020100300506032b656e04220420';
  const key = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from(prefix, 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const jwk = key.export({ format: 'jwk' });
  const pubName = jwk.kty === 'AKP' ? 'pub' : 'x';
  const privName = jwk.kty === 'AKP' ? 'priv' : 'd';
  const publicKey = crypto.createPublicKey(key);
  for (const [label, material, create] of [
    ['private', jwk, crypto.createPrivateKey],
    ['public', publicKey.export({ format: 'jwk' }), crypto.createPublicKey],
  ]) {
    capture(`${type}-${label}`, () => {
      const imported = create({ key: material, format: 'jwk' });
      assert(imported.equals(label === 'private' ? key : publicKey));
      return imported.export({ format: 'jwk' });
    });
  }
  const flip = Buffer.from(jwk[pubName], 'base64url'); flip[0] ^= 1;
  for (const [label, obj] of [
    ['missing-public', { ...jwk, [pubName]: undefined }],
    ['invalid-public-type', { ...jwk, [pubName]: 7 }],
    ['invalid-private-type', { ...jwk, [privName]: 7 }],
    ['short-public', { ...jwk, [pubName]: '' }],
    ['short-private', { ...jwk, [privName]: '' }],
    ['mismatch', { ...jwk, [pubName]: flip.toString('base64url') }],
  ]) capture(`${type}-${label}`, () => crypto.createPrivateKey({ key: obj, format: 'jwk' }).asymmetricKeyType);
}
for (const [label, key] of Object.entries({
  unknownOKP: { kty: 'OKP', crv: 'unknown', x: '' },
  wrongOKPCase: { kty: 'OKP', crv: 'ed25519', x: '' },
  unknownAKP: { kty: 'AKP', alg: 'unknown', pub: 7 },
  wrongAKPCase: { kty: 'AKP', alg: 'ml-kem-768', pub: '' },
  missingAKPName: { kty: 'AKP', pub: 7 },
  invalidAKPField: { kty: 'AKP', alg: 'ML-KEM-768', pub: 7 },
})) capture(label, () => crypto.createPublicKey({ key, format: 'jwk' }).asymmetricKeyType);
const retired = [
  ...['Ed448', 'X448'].map((crv) => ({ kty: 'OKP', crv })),
  ...['ML-KEM-512', 'ML-KEM-1024', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
    ...['SHA2', 'SHAKE'].flatMap((hash) => ['128f', '128s', '192f', '192s', '256f', '256s']
      .map((size) => `SLH-DSA-${hash}-${size}`))].map((alg) => ({ kty: 'AKP', alg })),
];
for (const key of retired) {
  const name = key.crv || key.alg;
  const pub = key.kty === 'OKP' ? 'x' : 'pub';
  const priv = key.kty === 'OKP' ? 'd' : 'priv';
  for (const [label, fields] of Object.entries({
    missing: {}, invalidType: { [pub]: 7 }, empty: { [pub]: '' },
    privateType: { [pub]: '', [priv]: 7 },
  })) capture(`${name}-${label}`, () => crypto.createPublicKey({ key: { ...key, ...fields }, format: 'jwk' }).asymmetricKeyType);
}
for (const kty of ['OKP', 'AKP']) {
  const fields = kty === 'OKP' ? ['crv', 'x', 'd'] : ['alg', 'pub', 'priv'];
  for (const failing of fields) {
    const visited = [];
    const key = { kty };
    for (const field of fields) Object.defineProperty(key, field, { get() {
      visited.push(field);
      if (field === failing) throw new Error(`getter:${field}`);
      return '';
    } });
    capture(`${kty}-getter-${failing}`, () => crypto.createPublicKey({ key, format: 'jwk' }));
    results[`${kty}-getter-${failing}`].visited = visited;
  }
}
console.log(JSON.stringify(results));
