'use strict';
const tls = require('node:tls');

const names = [
  'rsa_pss_rsae_sha256', 'rsa_pss_rsae_sha384', 'rsa_pss_rsae_sha512',
  'rsa_pss_pss_sha256', 'rsa_pss_pss_sha384', 'rsa_pss_pss_sha512',
  'rsa_pkcs1_sha1', 'rsa_pkcs1_sha224', 'rsa_pkcs1_sha256', 'rsa_pkcs1_sha384', 'rsa_pkcs1_sha512',
  'ecdsa_sha1', 'ecdsa_sha224', 'ecdsa_secp256r1_sha256', 'ecdsa_secp384r1_sha384',
  'ecdsa_secp521r1_sha512', 'ecdsa_brainpoolP256r1tls13_sha256',
  'ecdsa_brainpoolP384r1tls13_sha384', 'ecdsa_brainpoolP512r1tls13_sha512',
  'ecdsa_brainpoolP256r1_sha256', 'ecdsa_brainpoolP384r1_sha384',
  'ecdsa_brainpoolP512r1_sha512', 'dsa_sha1', 'dsa_sha224', 'dsa_sha256', 'dsa_sha384',
  'dsa_sha512', 'ed25519', 'ed448', 'mldsa44', 'mldsa65', 'mldsa87',
];
const inputs = [...names, ...names.map((name) => name.toUpperCase())];
for (const sign of ['RSA', 'RSA-PSS', 'PSS', 'ECDSA', 'DSA']) {
  for (const hash of ['SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512', 'SHA2-256', 'MD5']) {
    inputs.push(`${sign}+${hash}`, `${hash}+${sign}`);
  }
}
inputs.push('rsa+sHa256', 'RSA+Sha1', 'RSA+sha256', 'bad', '?bad', '?bad:?bad', '?bad:RSA+SHA256', 'RSA+SHA256:?bad',
            'ECDSA+SHA512:bad', 'bad:ECDSA+SHA512', 'RSA+SHA256:', ':RSA+SHA256',
            'RSA+SHA256::RSA+SHA384', 'RSA+SHA256:RSA+SHA256', ' RSA+SHA256 ',
            `?${'x'.repeat(40)}:RSA+SHA256`, 'RSA+SHA256\0:bad');
const results = inputs.map((sigalgs) => {
  try {
    tls.createSecureContext({ sigalgs });
    return { input: sigalgs, result: 'ok' };
  } catch (error) {
    return { input: sigalgs, result: error.code || 'invalid', message: error.message,
             properties: Object.keys(error), library: error.library, reason: error.reason };
  }
});
process.stdout.write(JSON.stringify(results));
